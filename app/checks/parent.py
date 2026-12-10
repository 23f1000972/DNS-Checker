"""Checks on how the parent (TLD) zone delegates the domain."""
from __future__ import annotations

import dns.name

from ..context import Context
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs


def _in_bailiwick(ns: str, zone: str) -> bool:
    return dns.name.from_text(ns).is_subdomain(dns.name.from_text(zone))


def run(ctx: Context) -> list[CheckResult]:
    d = ctx.delegation
    out: list[CheckResult] = []

    if d.error:
        out.append(CheckResult(
            "parent-lookup", "Delegation lookup", FAIL,
            "The delegation could not be determined from the parent zone.",
            [d.error],
            "Make sure the domain is registered and that the registrar has published nameservers for it. "
            "If the problem persists, the parent zone servers may be unreachable from this checker.",
            refs("rfc1034-zonecut", "rfc8906"),
        ))
        return out

    if not d.exists:
        out.append(CheckResult(
            "parent-exists", "Domain exists", FAIL,
            f"The parent zone '{d.parent_zone}' says {ctx.domain} does not exist (NXDOMAIN).",
            [f"Answer from {d.parent_server}"],
            "Check the spelling. If the domain is registered, it may have expired, be on registry hold, or "
            "have no nameservers assigned at the registrar – log in to your registrar and verify its status.",
            refs("rfc1034"),
        ))
        return out

    out.append(CheckResult(
        "parent-exists", "Domain exists", PASS,
        f"The domain is delegated by the '{d.parent_zone}' zone.",
        [f"Delegation answered by {d.parent_server}"],
    ))

    if not d.ns_names:
        out.append(CheckResult(
            "parent-ns", "Nameservers at parent", FAIL,
            "The parent zone returned no NS records for the domain.",
            recommendation="Set at least two nameservers for the domain at your registrar.",
            references=refs("rfc1034-zonecut", "rfc2182-count"),
        ))
        return out

    details = [f"{n}  [{', '.join(d.glue.get(n, [])) or 'no glue'}]" for n in d.ns_names]
    note = " (the parent servers are also authoritative for this zone)" if d.same_servers else ""
    out.append(CheckResult(
        "parent-ns", "Nameservers at parent", PASS,
        f"The parent zone lists {len(d.ns_names)} nameserver(s){note}.", details,
        references=refs("rfc1034-zonecut"),
    ))

    # Glue
    inb = [n for n in d.ns_names if _in_bailiwick(n, ctx.domain)]
    missing_glue = [n for n in inb if not d.glue.get(n)]
    if missing_glue:
        out.append(CheckResult(
            "parent-glue", "Glue records", FAIL,
            "In-bailiwick nameservers have no glue records at the parent – resolvers cannot reach them.",
            [f"Missing glue for {n}" for n in missing_glue],
            "At your registrar, register the nameserver host(s) (sometimes called 'child nameservers' or "
            "'host records') with their IPv4/IPv6 addresses so the registry publishes glue.",
            refs("rfc1034-zonecut"),
        ))
    elif inb:
        out.append(CheckResult(
            "parent-glue", "Glue records", PASS,
            "Glue records are present for all in-bailiwick nameservers.",
            [f"{n}: {', '.join(d.glue[n])}" for n in inb], references=refs("rfc1034-zonecut"),
        ))
    else:
        out.append(CheckResult(
            "parent-glue", "Glue records", INFO,
            "All nameservers are outside the domain, so no glue is required.",
            references=refs("rfc1034-zonecut"),
        ))

    # Glue vs actual A records
    mismatched = []
    for n, ips in d.glue.items():
        info = ctx.ns.get(n)
        if not info:
            continue
        actual = set(info.ipv4) | set(info.ipv6)
        if actual and set(ips) != actual and not set(ips) <= actual:
            mismatched.append(f"{n}: glue {sorted(ips)} vs zone {sorted(actual)}")
    if mismatched:
        out.append(CheckResult(
            "parent-glue-match", "Glue matches zone data", WARN,
            "Glue addresses at the parent differ from the A/AAAA records the nameservers resolve to.",
            mismatched,
            "Update the host records at your registrar so the glue IPs match the actual nameserver addresses.",
            refs("rfc1034-zonecut", "rfc1912"),
        ))

    # Parent vs child NS consistency
    parent, child = set(d.ns_names), set(ctx.child_ns_names)
    if not child:
        out.append(CheckResult(
            "parent-child-ns", "Parent/child NS consistency", FAIL,
            "None of the delegated nameservers returned the zone's NS records.",
            recommendation="Make sure the nameservers listed at the registrar actually serve this zone.",
            references=refs("rfc1034-zonecut", "rfc2181-auth"),
        ))
    elif parent == child:
        out.append(CheckResult(
            "parent-child-ns", "Parent/child NS consistency", PASS,
            "The NS records at the parent match the NS records in the zone.",
            references=refs("rfc1034-zonecut"),
        ))
    else:
        det = [f"Only at parent: {n}" for n in sorted(parent - child)] + \
              [f"Only in zone: {n}" for n in sorted(child - parent)]
        out.append(CheckResult(
            "parent-child-ns", "Parent/child NS consistency", WARN,
            "The nameservers listed at the parent differ from those listed in the zone itself.", det,
            "Make the NS set in your zone file identical to the nameservers configured at your registrar. "
            "Servers missing from the parent are never used by resolvers; servers missing from the zone may "
            "be dropped once the child NS set is cached.",
            refs("rfc1034-zonecut", "rfc2181-auth", "rfc1912"),
        ))
    return out
