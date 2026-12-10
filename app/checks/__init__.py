"""Check registry and runner."""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone

from ..context import build_context
from ..models import FAIL, INFO, PASS, STATUS_ORDER, WARN, Category, CheckResult, to_dict
from ..resolver import DNSClient
from . import mail_auth, mx, ns, parent, security, smtp, soa, www

CATEGORIES = [
    ("parent", "Parent", "How the parent (TLD) zone delegates the domain.", parent.run),
    ("ns", "Nameservers", "Health and configuration of the authoritative nameservers.", ns.run),
    ("soa", "SOA", "Start-of-authority record and zone timers.", soa.run),
    ("mx", "MX", "Mail exchanger records and mail server addresses.", mx.run),
    ("smtp", "Mail servers", "Live SMTP tests on port 25: greeting, STARTTLS, certificate, open relay.", smtp.run),
    ("mailauth", "Mail authentication", "SPF, DMARC, DKIM, MTA-STS, TLS-RPT and BIMI.", mail_auth.run),
    ("security", "DNSSEC & CAA", "Cryptographic signing of the zone and certificate issuance policy.", security.run),
    ("www", "Web", "Addresses of the domain apex and www host.", www.run),
]

CATEGORY_TIMEOUT = 40
log = logging.getLogger("dnschecker")


def _safe(fn, ctx) -> list[CheckResult]:
    try:
        return fn(ctx)
    except Exception:  # a broken check must never break the whole report
        # Details go to the server log only – exception text can expose internals.
        log.exception("check %s failed for %s", getattr(fn, "__module__", fn), getattr(ctx, "domain", "?"))
        return [CheckResult("internal-error", "Check could not complete", INFO,
                            "This check could not be completed. Please try again later.")]


def _summary(categories: list[Category]) -> dict:
    counts = {PASS: 0, WARN: 0, FAIL: 0, INFO: 0}
    for cat in categories:
        for r in cat.results:
            counts[r.status] += 1
    scored = counts[PASS] + counts[WARN] + counts[FAIL]
    score = round(100 * (counts[PASS] + 0.5 * counts[WARN]) / scored) if scored else 0
    if counts[FAIL]:
        score = min(score, 89)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    return {**counts, "score": score, "grade": grade}


def run_checks(domain: str, client: DNSClient | None = None) -> dict:
    start = time.monotonic()
    ctx = build_context(domain, client)
    notes = []
    d = ctx.delegation
    if d.exists and not d.error and not d.zone_cut and d.suggested_zone and d.suggested_zone != domain:
        notes.append(f"{domain} is not a delegated zone; it lives inside the zone {d.suggested_zone}. "
                     f"The report below covers {d.suggested_zone}.")
        domain = d.suggested_zone
        ctx = build_context(domain, ctx.client)
        d = ctx.delegation

    categories = [Category(k, n, desc) for k, n, desc, _ in CATEGORIES]
    if d.error or not d.exists or not d.zone_cut:
        categories[0].results = _safe(parent.run, ctx)
        if not d.zone_cut and not d.error:
            categories[0].results = [CheckResult(
                "parent-zone", "Zone delegation", FAIL, f"{domain} is not delegated as a DNS zone.")]
        categories = categories[:1]
    else:
        pool = ThreadPoolExecutor(max_workers=len(CATEGORIES))
        futures = {pool.submit(_safe, fn, ctx): cat for cat, (_, _, _, fn) in zip(categories, CATEGORIES)}
        done, not_done = wait(futures, timeout=CATEGORY_TIMEOUT)
        for f in done:
            futures[f].results = f.result()
        if not_done:
            log.warning("checks timed out for %s: %s", domain, [futures[f].key for f in not_done])
        for f in not_done:
            futures[f].results = [CheckResult("timeout", "Timed out", INFO,
                                              "These checks did not finish in time and were skipped.")]
        pool.shutdown(wait=False, cancel_futures=True)

    recs = [
        {"category": cat.name, "id": r.id, "title": r.title, "status": r.status,
         "summary": r.summary, "recommendation": r.recommendation,
         "references": [to_dict(x) for x in r.references]}
        for cat in categories for r in cat.results
        if r.status in (FAIL, WARN) and r.recommendation
    ]
    recs.sort(key=lambda x: STATUS_ORDER[x["status"]])
    return {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_ms": round((time.monotonic() - start) * 1000),
        "notes": notes,
        "summary": _summary(categories),
        "recommendations": recs,
        "categories": [to_dict(c) for c in categories],
    }
