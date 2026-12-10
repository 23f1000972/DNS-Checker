"""DNS query helpers built on dnspython.

`DNSClient` wraps two kinds of lookups:

* `lookup()` - a recursive lookup through the system resolver (cached per run);
* `query()`  - a single non-recursive query sent directly to a given server IP, used
  to talk to root/TLD servers and to the domain's authoritative nameservers.
"""
from __future__ import annotations

import ipaddress
import random
import threading
import time
from dataclasses import dataclass, field

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename

from .netguard import REFUSED, is_allowed_target

ROOT_SERVERS: list[tuple[str, str]] = [
    ("a.root-servers.net", "198.41.0.4"),
    ("b.root-servers.net", "170.247.170.2"),
    ("c.root-servers.net", "192.33.4.12"),
    ("d.root-servers.net", "199.7.91.13"),
    ("e.root-servers.net", "192.203.230.10"),
    ("f.root-servers.net", "192.5.5.241"),
    ("g.root-servers.net", "192.112.36.4"),
    ("h.root-servers.net", "198.97.190.53"),
    ("i.root-servers.net", "192.36.148.17"),
    ("j.root-servers.net", "192.58.128.30"),
    ("k.root-servers.net", "193.0.14.129"),
    ("l.root-servers.net", "199.7.83.42"),
    ("m.root-servers.net", "202.12.27.33"),
]


@dataclass
class Lookup:
    """Result of a recursive lookup."""

    records: list = field(default_factory=list)
    status: str = "NOERROR"  # NOERROR, NODATA, NXDOMAIN, SERVFAIL, TIMEOUT, ERROR
    canonical: str | None = None
    ttl: int | None = None

    @property
    def ok(self) -> bool:
        return bool(self.records)

    def texts(self) -> list[str]:
        return [r.to_text() for r in self.records]


@dataclass
class QueryResult:
    """Result of a direct query to a specific server."""

    response: dns.message.Message | None
    error: str | None
    rtt_ms: float | None = None


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def name_text(name) -> str:
    """Lower-case, no trailing dot."""
    if isinstance(name, dns.name.Name):
        name = name.to_text()
    return str(name).rstrip(".").lower()


class DNSClient:
    def __init__(self, timeout: float = 2.5, lifetime: float = 5.0):
        self.timeout = timeout
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = lifetime
        self._cache: dict[tuple, Lookup] = {}
        self._lock = threading.Lock()

    # ----------------------------------------------------------------- recursive
    def lookup(self, name: str, rdtype: str) -> Lookup:
        key = (name_text(name), rdtype)
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        result = self._lookup(name, rdtype)
        with self._lock:
            self._cache[key] = result
        return result

    def _lookup(self, name: str, rdtype: str) -> Lookup:
        try:
            ans = self.resolver.resolve(name, rdtype, raise_on_no_answer=False)
            if ans.rrset is None:
                return Lookup([], "NODATA")
            return Lookup(list(ans.rrset), "NOERROR", name_text(ans.canonical_name), ans.rrset.ttl)
        except dns.resolver.NXDOMAIN:
            return Lookup([], "NXDOMAIN")
        except dns.resolver.NoNameservers:
            return Lookup([], "SERVFAIL")
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            return Lookup([], "TIMEOUT")
        except Exception:
            return Lookup([], "ERROR")

    def addresses(self, host: str) -> tuple[list[str], list[str]]:
        v4 = [r.address for r in self.lookup(host, "A").records]
        v6 = [r.address for r in self.lookup(host, "AAAA").records]
        return v4, v6

    def ptr(self, ip: str) -> list[str]:
        try:
            rev = dns.reversename.from_address(ip)
        except Exception:
            return []
        return [name_text(r.target) for r in self.lookup(rev.to_text(), "PTR").records]

    def txt(self, name: str) -> Lookup:
        return self.lookup(name, "TXT")

    @staticmethod
    def txt_strings(lookup: Lookup) -> list[str]:
        """Join the character-strings of each TXT record."""
        out = []
        for r in lookup.records:
            out.append(b"".join(r.strings).decode("utf-8", errors="replace"))
        return out

    # ------------------------------------------------------------------- direct
    def query(
        self,
        name: str,
        rdtype: str,
        server_ip: str,
        *,
        tcp: bool = False,
        recursion: bool = False,
        want_dnssec: bool = False,
        timeout: float | None = None,
    ) -> QueryResult:
        if not is_allowed_target(server_ip):
            return QueryResult(None, REFUSED)
        timeout = timeout or self.timeout
        q = dns.message.make_query(name, rdtype, want_dnssec=want_dnssec)
        if not recursion:
            q.flags &= ~dns.flags.RD
        start = time.monotonic()
        try:
            if tcp:
                resp = dns.query.tcp(q, server_ip, timeout=timeout)
            else:
                resp = dns.query.udp(q, server_ip, timeout=timeout, ignore_unexpected=True)
                if resp.flags & dns.flags.TC:
                    resp = dns.query.tcp(q, server_ip, timeout=timeout)
            return QueryResult(resp, None, round((time.monotonic() - start) * 1000, 1))
        except dns.exception.Timeout:
            return QueryResult(None, "timeout")
        except OSError as exc:
            return QueryResult(None, f"network error ({exc.strerror or exc})")
        except Exception as exc:
            return QueryResult(None, f"error ({type(exc).__name__})")


# ------------------------------------------------------------------ delegation
@dataclass
class Delegation:
    domain: str
    exists: bool = True
    zone_cut: bool = True
    parent_zone: str | None = None
    parent_server: str | None = None  # "name (ip)" of the parent server that answered
    ns_names: list[str] = field(default_factory=list)
    glue: dict[str, list[str]] = field(default_factory=dict)
    suggested_zone: str | None = None
    error: str | None = None
    same_servers: bool = False  # parent servers are also authoritative for the child


def _extract_glue(resp: dns.message.Message) -> dict[str, list[str]]:
    glue: dict[str, list[str]] = {}
    for rrset in resp.additional:
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            glue.setdefault(name_text(rrset.name), []).extend(r.address for r in rrset)
    return glue


def find_delegation(client: DNSClient, domain: str, max_depth: int = 12) -> Delegation:
    """Walk down from the root servers to find how the parent zone delegates `domain`."""
    target = dns.name.from_text(domain)
    servers = random.sample(ROOT_SERVERS, len(ROOT_SERVERS))
    zone = dns.name.root
    for _ in range(max_depth):
        resp = None
        used = None
        errors = []
        for host, ip in servers[:5]:
            r = client.query(domain, "NS", ip)
            if r.response is not None and r.response.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                resp, used = r.response, f"{host} ({ip})"
                break
            errors.append(f"{host} ({ip}): {r.error or dns.rcode.to_text(r.response.rcode())}")
        if resp is None:
            return Delegation(domain, error=f"No usable answer from the servers of zone "
                              f"'{name_text(zone) or '.'}': " + "; ".join(errors))
        zone_txt = name_text(zone) or "."
        if resp.rcode() == dns.rcode.NXDOMAIN:
            return Delegation(domain, exists=False, parent_zone=zone_txt, parent_server=used)

        ns_answer = [rr for rr in resp.answer if rr.rdtype == dns.rdatatype.NS and rr.name == target]
        if ns_answer:
            return Delegation(
                domain, parent_zone=zone_txt, parent_server=used,
                ns_names=sorted(name_text(r.target) for r in ns_answer[0]),
                glue=_extract_glue(resp), same_servers=True,
            )
        ns_auth = [rr for rr in resp.authority if rr.rdtype == dns.rdatatype.NS]
        if ns_auth:
            rr = ns_auth[0]
            if rr.name == target:
                return Delegation(
                    domain, parent_zone=zone_txt, parent_server=used,
                    ns_names=sorted(name_text(r.target) for r in rr),
                    glue=_extract_glue(resp),
                )
            if target.is_subdomain(rr.name) and rr.name != zone and rr.name.is_subdomain(zone):
                zone = rr.name
                glue = _extract_glue(resp)
                nxt: list[tuple[str, str]] = []
                for r in rr:
                    host = name_text(r.target)
                    ips = [ip for ip in glue.get(host, []) if ":" not in ip]
                    nxt.extend((host, ip) for ip in ips)
                if not nxt:  # no glue: resolve the nameserver names ourselves
                    for r in list(rr)[:4]:
                        host = name_text(r.target)
                        v4, _ = client.addresses(host)
                        nxt.extend((host, ip) for ip in v4)
                if not nxt:
                    return Delegation(domain, error=f"Could not find addresses for the nameservers of '{name_text(zone)}'.")
                random.shuffle(nxt)
                servers = nxt
                continue
        soa = [rr for rr in resp.authority if rr.rdtype == dns.rdatatype.SOA]
        cname = [rr for rr in resp.answer if rr.rdtype == dns.rdatatype.CNAME and rr.name == target]
        if cname and not soa:
            # The name is an alias inside the zone we just reached – not a zone of its own.
            return Delegation(domain, zone_cut=False, parent_zone=zone_txt, parent_server=used,
                              suggested_zone=zone_txt if zone_txt != "." else None)
        if soa:
            return Delegation(domain, zone_cut=False, parent_zone=zone_txt, parent_server=used,
                              suggested_zone=name_text(soa[0].name))
        return Delegation(domain, error=f"Unexpected response from {used} while looking up the delegation.")
    return Delegation(domain, error="Delegation chain too deep.")
