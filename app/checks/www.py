"""Apex and www host checks."""
from __future__ import annotations

from ..context import Context
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs
from ..resolver import is_public_ip


def run(ctx: Context) -> list[CheckResult]:
    c = ctx.client
    out: list[CheckResult] = []

    # CNAME at apex – query an authoritative server directly
    ip = ctx.authoritative_ip()
    apex_cname = False
    if ip:
        r = c.query(ctx.domain, "CNAME", ip)
        if r.response is not None:
            apex_cname = any(rr.rdtype == 5 for rr in r.response.answer)
    if apex_cname:
        out.append(CheckResult(
            "apex-cname", "No CNAME at zone apex", FAIL,
            "The zone apex has a CNAME record, which conflicts with the mandatory SOA and NS records.",
            recommendation="Replace the apex CNAME with A/AAAA records, or use your DNS provider's ALIAS/ANAME/"
                           "CNAME-flattening feature.",
            references=refs("rfc1034-cname", "rfc1912-cname")))

    for host in (ctx.domain, f"www.{ctx.domain}"):
        v4 = c.lookup(host, "A")
        v6 = c.lookup(host, "AAAA")
        ips = [r.address for r in v4.records] + [r.address for r in v6.records]
        key = "apex" if host == ctx.domain else "www"
        if not ips:
            out.append(CheckResult(
                f"{key}-a", f"Address of {host}", INFO, f"{host} has no A/AAAA record ({v4.status}).",
                recommendation="Fine if no website is hosted here; otherwise add A/AAAA records." if key == "apex"
                else f"Many users type www.{ctx.domain}; consider adding a record that points to your website.",
                references=refs("rfc1034")))
            continue
        det = []
        canon = v4.canonical or v6.canonical
        if canon and canon != host:
            det.append(f"{host} is an alias (CNAME) for {canon}")
        det += ips
        private = [i for i in ips if not is_public_ip(i)]
        if private:
            out.append(CheckResult(f"{key}-a", f"Address of {host}", FAIL,
                                   f"{host} resolves to private/reserved addresses.", det,
                                   "Publish only public addresses in public DNS.", refs("rfc6890")))
        else:
            out.append(CheckResult(f"{key}-a", f"Address of {host}", PASS,
                                   f"{host} resolves to {len(ips)} address(es)" + ("" if v6.ok else " (IPv4 only)") + ".",
                                   det, references=refs("rfc1034")))
        if not v6.ok and v4.ok:
            out.append(CheckResult(f"{key}-ipv6", f"IPv6 for {host}", INFO, f"{host} has no AAAA record.",
                                   recommendation="Consider adding AAAA records so IPv6-only clients can reach the site.",
                                   references=refs("rfc3596")))
    return out
