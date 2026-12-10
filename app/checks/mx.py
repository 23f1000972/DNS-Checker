"""Checks on the domain's MX records and mail server addresses."""
from __future__ import annotations

import ipaddress
from concurrent.futures import ThreadPoolExecutor

from ..context import Context
from ..limits import MAX_MX
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs
from ..resolver import is_public_ip, name_text


def get_mx(ctx: Context) -> tuple[list[tuple[int, str]], str]:
    """MX records sorted by preference, capped at MAX_MX (the record set is attacker-controlled)."""
    lk = ctx.client.lookup(ctx.domain, "MX")
    return sorted((r.preference, name_text(r.exchange)) for r in lk.records)[:MAX_MX], lk.status


def is_null_mx(mx: list[tuple[int, str]]) -> bool:
    return len(mx) == 1 and mx[0][1] in ("", ".")


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def run(ctx: Context) -> list[CheckResult]:
    out: list[CheckResult] = []
    mx, status = get_mx(ctx)
    c = ctx.client

    if not mx:
        a = c.lookup(ctx.domain, "A").ok or c.lookup(ctx.domain, "AAAA").ok
        out.append(CheckResult(
            "mx-present", "MX records", WARN,
            f"No MX records found ({status})." + (" Senders will fall back to the domain's A/AAAA record (implicit MX)." if a else ""),
            recommendation="If the domain receives mail, add MX records pointing to your mail servers. "
                           "If it never receives mail, publish a null MX ('MX 0 .') so senders fail fast.",
            references=refs("rfc5321-mx", "rfc7505"),
        ))
        return out
    if is_null_mx(mx):
        out.append(CheckResult(
            "mx-present", "MX records", PASS,
            "The domain publishes a null MX: it explicitly accepts no e-mail.",
            references=refs("rfc7505"),
        ))
        return out

    hosts = [h for _, h in mx]
    total = len(c.lookup(ctx.domain, "MX").records)
    if total > len(mx):
        out.append(CheckResult(
            "mx-truncated", "MX records tested", INFO,
            f"{total} MX records are published; only the {len(mx)} most preferred were tested.",
            recommendation="Very large MX sets are unusual; consider trimming unused entries.",
            references=refs("rfc5321-mx"),
        ))
    with ThreadPoolExecutor(max_workers=8) as pool:
        addrs = dict(zip(hosts, pool.map(c.addresses, hosts)))
        cnames = dict(zip(hosts, pool.map(lambda h: c.lookup(h, "CNAME").ok, hosts)))

    out.append(CheckResult(
        "mx-present", "MX records", PASS, f"{len(mx)} MX record(s) found.",
        [f"{p:>3}  {h}  [{', '.join(addrs[h][0] + addrs[h][1]) or 'no address'}]" for p, h in mx],
        references=refs("rfc5321-mx"),
    ))

    if len(mx) == 1:
        out.append(CheckResult(
            "mx-redundancy", "MX redundancy", INFO,
            "Only one MX record is published.",
            recommendation="A single MX is fine if that host is highly available (e.g. a hosted service). "
                           "Otherwise add a backup MX with a higher preference value.",
            references=refs("rfc5321-mx"),
        ))

    iplit = [h for h in hosts if _is_ip(h)]
    if iplit:
        out.append(CheckResult(
            "mx-ip", "MX targets are host names", FAIL,
            "Some MX records contain IP addresses instead of host names.", iplit,
            "MX records must point to a host name that has A/AAAA records, never directly to an IP.",
            refs("rfc5321-mx", "rfc1912"),
        ))

    cn = [h for h in hosts if cnames[h]]
    out.append(CheckResult(
        "mx-cname", "MX targets are not CNAMEs", FAIL if cn else PASS,
        "Some MX records point to an alias (CNAME)." if cn else "No MX record points to a CNAME.", cn,
        "Point MX records at the canonical host name (the target of the CNAME)." if cn else None,
        refs("rfc2181-nsmx", "rfc5321-mx"),
    ))

    unresolved = [h for h in hosts if not (addrs[h][0] or addrs[h][1]) and not _is_ip(h)]
    out.append(CheckResult(
        "mx-resolve", "MX hosts resolve", FAIL if unresolved else PASS,
        "Some MX host names do not resolve to an IP address." if unresolved else "All MX host names resolve.",
        unresolved,
        "Create A/AAAA records for these mail hosts or remove the stale MX records." if unresolved else None,
        refs("rfc5321-mx"),
    ))

    private = [f"{h}: {ip}" for h in hosts for ip in addrs[h][0] + addrs[h][1] if not is_public_ip(ip)]
    out.append(CheckResult(
        "mx-public", "MX hosts use public IPs", FAIL if private else PASS,
        "Some MX hosts resolve to private/reserved addresses." if private else "All MX addresses are publicly routable.",
        private,
        "Only publish publicly reachable addresses for mail exchangers." if private else None,
        refs("rfc6890"),
    ))

    ipmap: dict[str, list[str]] = {}
    for h in hosts:
        for ip in addrs[h][0]:
            ipmap.setdefault(ip, []).append(h)
    dup = [f"{ip}: {', '.join(v)}" for ip, v in ipmap.items() if len(v) > 1]
    if dup:
        out.append(CheckResult(
            "mx-dup", "Distinct MX addresses", INFO,
            "Several MX names point to the same IP address (no extra redundancy).", dup,
            references=refs("rfc5321-mx"),
        ))

    # Reverse DNS / FCrDNS
    ips = [(h, ip) for h in hosts for ip in addrs[h][0] + addrs[h][1] if is_public_ip(ip)][:12]
    with ThreadPoolExecutor(max_workers=8) as pool:
        ptrs = list(pool.map(lambda t: c.ptr(t[1]), ips))
    missing, mismatch, good = [], [], []
    for (h, ip), names in zip(ips, ptrs):
        if not names:
            missing.append(f"{ip} ({h})")
            continue
        fwd = set()
        for n in names:
            v4, v6 = c.addresses(n)
            fwd |= set(v4) | set(v6)
        (good if ip in fwd else mismatch).append(f"{ip} → {', '.join(names)}")
    if missing:
        out.append(CheckResult(
            "mx-ptr", "Reverse DNS (PTR) for mail servers", WARN,
            "Some mail server IPs have no PTR record. If these hosts also send mail, many receivers will "
            "reject or penalise it.",
            missing + good + mismatch,
            "Ask the owner of the IP block (your hosting provider/ISP) to set a PTR record that resolves back to "
            "the server's host name (forward-confirmed reverse DNS).",
            refs("rfc1912-ptr", "google-senders"),
        ))
    elif mismatch:
        out.append(CheckResult(
            "mx-ptr", "Reverse DNS (PTR) for mail servers", WARN,
            "PTR records exist but some do not resolve back to the same IP (no forward-confirmed reverse DNS).",
            mismatch + good,
            "Make sure each PTR name has an A/AAAA record pointing back to the same IP.",
            refs("rfc1912-ptr", "google-senders"),
        ))
    elif good:
        out.append(CheckResult(
            "mx-ptr", "Reverse DNS (PTR) for mail servers", PASS,
            "All mail server IPs have forward-confirmed reverse DNS.", good,
            references=refs("rfc1912-ptr", "google-senders"),
        ))

    with6 = [h for h in hosts if addrs[h][1]]
    out.append(CheckResult(
        "mx-ipv6", "IPv6 for mail servers", PASS if with6 else INFO,
        f"{len(with6)} of {len(hosts)} MX hosts have IPv6 addresses." if with6
        else "No MX host has an IPv6 address.",
        with6, None if with6 else "Consider adding AAAA records for your mail servers to accept mail over IPv6.",
        refs("rfc3596"),
    ))

    # DANE TLSA (informational)
    with ThreadPoolExecutor(max_workers=8) as pool:
        tlsa = dict(zip(hosts, pool.map(lambda h: c.lookup(f"_25._tcp.{h}", "TLSA").ok, hosts)))
    have = [h for h, ok in tlsa.items() if ok]
    out.append(CheckResult(
        "mx-dane", "DANE (TLSA) for MX hosts", PASS if have else INFO,
        f"TLSA records found for {len(have)} of {len(hosts)} MX hosts." if have else "No DANE TLSA records for the MX hosts.",
        have,
        None if have else "Optional: with DNSSEC enabled, publish TLSA records at _25._tcp.<mx-host> to "
                          "authenticate your mail servers' TLS certificates (DANE).",
        refs("rfc7672"),
    ))
    return out
