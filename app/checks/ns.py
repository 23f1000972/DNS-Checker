"""Checks on the domain's authoritative nameservers."""
from __future__ import annotations

import ipaddress
import re

from ..context import Context
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs
from ..resolver import is_public_ip

_HOST = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def run(ctx: Context) -> list[CheckResult]:
    out: list[CheckResult] = []
    infos = [ctx.ns[n] for n in ctx.all_ns_names if n in ctx.ns]
    names = [i.name for i in infos]

    if ctx.truncated_ns:
        out.append(CheckResult(
            "ns-truncated", "Nameservers tested", INFO,
            f"Only the first {len(infos)} nameservers were tested; {len(ctx.truncated_ns)} more were skipped.",
            ctx.truncated_ns[:20],
            "Very large NS sets are unusual – 2 to 6 nameservers is typical.", refs("rfc2182-count"),
        ))

    # Count
    n = len(ctx.all_ns_names)
    if n < 2:
        out.append(CheckResult(
            "ns-count", "Number of nameservers", FAIL,
            f"Only {n} nameserver is configured – a single failure takes the whole domain offline.",
            ctx.all_ns_names,
            "Add at least one more nameserver, ideally on a different network and in a different location "
            "(many DNS providers offer secondary DNS).",
            refs("rfc2182-count", "rfc2182-diversity"),
        ))
    else:
        out.append(CheckResult(
            "ns-count", "Number of nameservers", PASS,
            f"{n} nameservers are configured (at least 2 required, 3–4 recommended).",
            ctx.all_ns_names, references=refs("rfc2182-count"),
        ))

    # Valid hostnames
    bad = []
    for name in names:
        try:
            ipaddress.ip_address(name)
            bad.append(f"{name} (IP address used as NS name)")
            continue
        except ValueError:
            pass
        if not all(_HOST.match(lbl) for lbl in name.split(".")):
            bad.append(name)
    out.append(CheckResult(
        "ns-names", "Nameserver host names", FAIL if bad else PASS,
        "Some nameserver names are not valid host names." if bad else "All nameserver names are valid host names.",
        bad,
        "NS records must contain host names (letters, digits, hyphens), never IP addresses or underscores." if bad else None,
        refs("rfc1123-names"),
    ))

    # Resolvable
    unresolved = [i.name for i in infos if not i.ipv4 and not i.ipv6]
    out.append(CheckResult(
        "ns-resolve", "Nameserver addresses", FAIL if unresolved else PASS,
        "Some nameserver names do not resolve to an IP address." if unresolved
        else "Every nameserver name resolves to an IP address.",
        [f"{i.name}: {', '.join(i.ipv4 + i.ipv6) or 'NO ADDRESS'}" for i in infos],
        "Create A (and AAAA) records for the nameserver host names, or remove the dead NS records." if unresolved else None,
        refs("rfc1034-zonecut", "rfc1912"),
    ))

    # CNAME
    cn = [i.name for i in infos if i.is_cname]
    out.append(CheckResult(
        "ns-cname", "Nameservers are not CNAMEs", FAIL if cn else PASS,
        "Some NS records point to an alias (CNAME)." if cn else "No NS record points to a CNAME.",
        cn,
        "Point NS records directly at the canonical host name that has A/AAAA records." if cn else None,
        refs("rfc2181-nsmx", "rfc1912-cname"),
    ))

    # Responding
    dead = [f"{i.name} ({i.queried_ip or 'no IPv4'}): {i.error}" for i in infos if not i.responded]
    out.append(CheckResult(
        "ns-respond", "Nameservers respond", FAIL if dead else PASS,
        "Some nameservers did not respond to DNS queries." if dead else "All nameservers responded to queries.",
        dead or [f"{i.name} ({i.queried_ip}) – {i.rtt_ms} ms" for i in infos],
        "Check that UDP and TCP port 53 are open on these servers and that the DNS service is running. "
        "Remove decommissioned servers from both the zone and the registrar." if dead else None,
        refs("rfc8906", "rfc2182"),
    ))

    # Authoritative (lame delegation)
    lame = [f"{i.name}: {'rcode ' + i.rcode if i.rcode and i.rcode != 'NOERROR' else 'answer without AA flag / no SOA'}"
            for i in infos if i.responded and not i.authoritative]
    out.append(CheckResult(
        "ns-auth", "Authoritative answers (no lame delegation)", FAIL if lame else PASS,
        "Some nameservers are not authoritative for the zone (lame delegation)." if lame
        else "All responding nameservers answer authoritatively for the zone.",
        lame,
        "Configure the zone on every listed nameserver (as primary or secondary), or remove servers that "
        "don't host it from the NS set and the registrar." if lame else None,
        refs("rfc1912", "rfc2181-auth"),
    ))

    # NS set consistency between servers
    sets = {i.name: tuple(i.ns_set) for i in infos if i.authoritative}
    if len(set(sets.values())) > 1:
        out.append(CheckResult(
            "ns-consistent", "Consistent NS records", WARN,
            "Nameservers return different NS record sets – zone data is out of sync.",
            [f"{k}: {', '.join(v)}" for k, v in sets.items()],
            "Ensure zone transfers (AXFR/IXFR) to all secondaries work and that every server serves the same zone version.",
            refs("rfc1912", "rfc2182"),
        ))
    elif sets:
        out.append(CheckResult(
            "ns-consistent", "Consistent NS records", PASS,
            "All authoritative nameservers return the same NS records.",
        ))

    # Open recursion
    rec = [f"{i.name} ({i.queried_ip})" for i in infos if i.open_recursion]
    out.append(CheckResult(
        "ns-recursion", "No open recursion", FAIL if rec else PASS,
        "Some authoritative nameservers also act as open recursive resolvers." if rec
        else "None of the nameservers allow recursive queries from the Internet.",
        rec,
        "Disable recursion on authoritative servers (e.g. BIND: 'recursion no;' / restrict 'allow-recursion' "
        "to trusted networks). Open resolvers are abused for DNS amplification attacks." if rec else None,
        refs("rfc5358"),
    ))

    # TCP
    tcp_bad = [f"{i.name} ({i.queried_ip}): {i.tcp_error}" for i in infos if i.responded and i.tcp_ok is False]
    out.append(CheckResult(
        "ns-tcp", "DNS over TCP", FAIL if tcp_bad else PASS,
        "Some nameservers do not answer over TCP port 53." if tcp_bad else "All nameservers answer over TCP.",
        tcp_bad,
        "Allow TCP port 53 in firewalls. TCP is mandatory for large responses (DNSSEC) and truncated answers." if tcp_bad else None,
        refs("rfc7766"),
    ))

    # Public IPs
    private = [f"{i.name}: {ip}" for i in infos for ip in i.ipv4 + i.ipv6 if not is_public_ip(ip)]
    if private:
        out.append(CheckResult(
            "ns-public", "Public IP addresses", FAIL,
            "Some nameservers resolve to private/reserved IP addresses unreachable from the Internet.", private,
            "Publish only globally routable addresses for public nameservers.", refs("rfc6890", "rfc1912"),
        ))

    # Network diversity
    v4 = [ip for i in infos for ip in i.ipv4]
    nets = {str(ipaddress.ip_network(f"{ip}/24", strict=False)) for ip in v4}
    if len(v4) >= 2 and len(nets) < 2:
        out.append(CheckResult(
            "ns-diversity", "Network diversity", WARN,
            "All nameservers are in the same /24 network – a single network outage can take them all down.",
            sorted(nets),
            "Place at least one nameserver in a different network (different /24 and ideally a different AS / provider).",
            refs("rfc2182-diversity"),
        ))
    elif v4:
        out.append(CheckResult(
            "ns-diversity", "Network diversity", PASS,
            f"Nameservers are spread over {len(nets)} different /24 networks.", sorted(nets),
            references=refs("rfc2182-diversity"),
        ))
    shared = {}
    for i in infos:
        for ip in i.ipv4:
            shared.setdefault(ip, []).append(i.name)
    dup = [f"{ip}: {', '.join(v)}" for ip, v in shared.items() if len(v) > 1]
    if dup:
        out.append(CheckResult(
            "ns-dup-ip", "Distinct nameserver addresses", WARN,
            "Different nameserver names share the same IP address, so they offer no redundancy.", dup,
            "Give each nameserver its own server/IP address.", refs("rfc2182-diversity"),
        ))

    # IPv6
    with6 = [i.name for i in infos if i.ipv6]
    out.append(CheckResult(
        "ns-ipv6", "IPv6 reachability", PASS if with6 else WARN,
        f"{len(with6)} of {len(infos)} nameservers have IPv6 addresses." if with6
        else "None of the nameservers has an IPv6 (AAAA) address.",
        with6,
        None if with6 else "Add AAAA records for your nameservers (and IPv6 glue at the registrar) so IPv6-only "
                           "resolvers can reach the zone.",
        refs("rfc3596"),
    ))
    return out
