"""Collects the shared DNS data (delegation + per-nameserver answers) that checks rely on."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import dns.flags
import dns.rcode
import dns.rdatatype

from .limits import MAX_NS
from .netguard import is_allowed_target
from .resolver import Delegation, DNSClient, find_delegation, name_text

# A name outside of any zone a typical authoritative server hosts; used to detect open resolvers.
RECURSION_PROBE = "www.wikipedia.org"


@dataclass
class NSInfo:
    name: str
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    is_cname: bool = False
    queried_ip: str | None = None
    responded: bool = False
    error: str | None = None
    rcode: str | None = None
    authoritative: bool = False
    soa: object | None = None  # dns.rdtypes.ANY.SOA.SOA
    ns_set: list[str] = field(default_factory=list)
    open_recursion: bool | None = None
    tcp_ok: bool | None = None
    tcp_error: str | None = None
    rtt_ms: float | None = None


@dataclass
class Context:
    domain: str
    client: DNSClient
    delegation: Delegation
    ns: dict[str, NSInfo] = field(default_factory=dict)
    child_ns_names: list[str] = field(default_factory=list)
    truncated_ns: list[str] = field(default_factory=list)

    @property
    def parent_ns_names(self) -> list[str]:
        return self.delegation.ns_names

    @property
    def all_ns_names(self) -> list[str]:
        return sorted(set(self.parent_ns_names) | set(self.child_ns_names))

    @property
    def responding(self) -> list[NSInfo]:
        return [n for n in self.ns.values() if n.responded]

    def authoritative_ip(self) -> str | None:
        for n in self.ns.values():
            if n.authoritative and n.queried_ip:
                return n.queried_ip
        return None


def _probe_nameserver(client: DNSClient, domain: str, name: str, glue: dict[str, list[str]]) -> NSInfo:
    info = NSInfo(name)
    v4, v6 = client.addresses(name)
    glue_ips = glue.get(name, [])
    info.ipv4 = v4 or [ip for ip in glue_ips if ":" not in ip]
    info.ipv6 = v6 or [ip for ip in glue_ips if ":" in ip]
    info.is_cname = client.lookup(name, "CNAME").ok
    if not info.ipv4:
        info.error = "no IPv4 address" if info.ipv6 else "name does not resolve"
        return info

    allowed = [ip for ip in info.ipv4 if is_allowed_target(ip)]
    if not allowed:
        # Never send packets to loopback/private/metadata addresses named by the zone (SSRF).
        info.error = "not queried: address is not publicly routable"
        return info
    ip = allowed[0]
    info.queried_ip = ip
    soa = client.query(domain, "SOA", ip)
    if soa.response is None:
        info.error = soa.error
        return info
    resp = soa.response
    info.responded = True
    info.rtt_ms = soa.rtt_ms
    info.rcode = dns.rcode.to_text(resp.rcode())
    info.authoritative = bool(resp.flags & dns.flags.AA) and resp.rcode() == dns.rcode.NOERROR
    for rrset in resp.answer:
        if rrset.rdtype == dns.rdatatype.SOA:
            info.soa = rrset[0]
            break
    if info.soa is None:
        info.authoritative = False

    ns = client.query(domain, "NS", ip)
    if ns.response is not None:
        for rrset in ns.response.answer:
            if rrset.rdtype == dns.rdatatype.NS:
                info.ns_set = sorted(name_text(r.target) for r in rrset)

    rec = client.query(RECURSION_PROBE, "A", ip, recursion=True)
    if rec.response is not None:
        r = rec.response
        info.open_recursion = bool(r.flags & dns.flags.RA) and r.rcode() == dns.rcode.NOERROR and any(
            rr.rdtype in (dns.rdatatype.A, dns.rdatatype.CNAME) for rr in r.answer
        )
    else:
        info.open_recursion = False

    tcp = client.query(domain, "SOA", ip, tcp=True)
    info.tcp_ok = tcp.response is not None
    info.tcp_error = tcp.error
    return info


def build_context(domain: str, client: DNSClient | None = None) -> Context:
    client = client or DNSClient()
    delegation = find_delegation(client, domain)
    ctx = Context(domain, client, delegation)
    if not delegation.exists or delegation.error or not delegation.zone_cut:
        return ctx

    # NS records as published by the zone itself (via the recursive resolver).
    child = client.lookup(domain, "NS")
    names = {name_text(r.target) for r in child.records}
    candidates = sorted(set(delegation.ns_names) | names)
    if len(candidates) > MAX_NS:  # bound the work an attacker-controlled NS set can cause
        ctx.truncated_ns = candidates[MAX_NS:]
        candidates = candidates[:MAX_NS]
    with ThreadPoolExecutor(max_workers=8) as pool:
        infos = list(pool.map(lambda n: _probe_nameserver(client, domain, n, delegation.glue), candidates))
    ctx.ns = {i.name: i for i in infos}
    # Child NS set = union of what every authoritative server says.
    for i in infos:
        if i.authoritative:
            names.update(i.ns_set)
    ctx.child_ns_names = sorted(names)
    # Probe any NS names only known from the child side that we missed.
    missing = [n for n in ctx.child_ns_names if n not in ctx.ns and n not in ctx.truncated_ns]
    missing = missing[: max(0, MAX_NS - len(ctx.ns))]
    for n in missing:
        ctx.ns[n] = _probe_nameserver(client, domain, n, delegation.glue)
    return ctx
