"""Checks on the zone's SOA record."""
from __future__ import annotations

import datetime as dt

from ..context import Context
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs
from ..resolver import name_text


def _fmt(seconds: int) -> str:
    for unit, size in (("weeks", 604800), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{seconds} s ({n} {unit if n != 1 else unit[:-1]})"
    return f"{seconds} s"


def run(ctx: Context) -> list[CheckResult]:
    out: list[CheckResult] = []
    soas = {n.name: n.soa for n in ctx.ns.values() if n.soa is not None}
    if not soas:
        out.append(CheckResult(
            "soa-present", "SOA record", FAIL, "No nameserver returned an SOA record for the zone.",
            recommendation="Every zone must have exactly one SOA record at its apex – check the zone is loaded on your nameservers.",
            references=refs("rfc1035-soa"),
        ))
        return out

    # Serial consistency
    serials = {name: s.serial for name, s in soas.items()}
    if len(set(serials.values())) > 1:
        out.append(CheckResult(
            "soa-serial-sync", "SOA serial consistency", WARN,
            "Nameservers report different SOA serial numbers – secondaries are out of sync.",
            [f"{k}: {v}" for k, v in sorted(serials.items())],
            "Check that zone transfers (AXFR/IXFR) and NOTIFY from the primary to every secondary work. "
            "A short-lived mismatch right after a change is normal.",
            refs("rfc1912-soa", "rfc1982"),
        ))
    else:
        out.append(CheckResult(
            "soa-serial-sync", "SOA serial consistency", PASS,
            f"All {len(serials)} nameservers report the same serial ({next(iter(serials.values()))}).",
            references=refs("rfc1912-soa"),
        ))

    # Use the most common SOA as reference
    soa = max(soas.values(), key=lambda s: list(serials.values()).count(s.serial))
    mname, rname = name_text(soa.mname), name_text(soa.rname)
    out.append(CheckResult(
        "soa-record", "SOA record", PASS, "SOA record found.",
        [f"Primary nameserver (MNAME): {mname}", f"Responsible mailbox (RNAME): {rname}",
         f"Serial: {soa.serial}", f"Refresh: {_fmt(soa.refresh)}", f"Retry: {_fmt(soa.retry)}",
         f"Expire: {_fmt(soa.expire)}", f"Minimum / negative TTL: {_fmt(soa.minimum)}"],
        references=refs("rfc1035-soa"),
    ))

    # MNAME
    if mname in ctx.all_ns_names:
        out.append(CheckResult("soa-mname", "Primary nameserver (MNAME)", PASS,
                               f"MNAME {mname} is one of the listed nameservers.", references=refs("rfc1035-soa")))
    else:
        out.append(CheckResult(
            "soa-mname", "Primary nameserver (MNAME)", INFO,
            f"MNAME {mname} is not in the NS set (a 'hidden primary' setup).",
            recommendation="This is fine for hidden-primary setups. Otherwise set MNAME to the name of your "
                           "primary nameserver so dynamic updates and NOTIFY work as expected.",
            references=refs("rfc1035-soa", "rfc1912-soa"),
        ))

    # RNAME
    if "@" in rname or rname.count(".") < 1:
        out.append(CheckResult(
            "soa-rname", "Responsible mailbox (RNAME)", WARN,
            f"RNAME '{rname}' is not a valid mailbox in DNS format.",
            recommendation="Write the administrator e-mail with the '@' replaced by a dot, "
                           "e.g. hostmaster@example.com → hostmaster.example.com.",
            references=refs("rfc1035-soa", "rfc1912-soa"),
        ))
    else:
        user, _, host = rname.partition(".")
        out.append(CheckResult("soa-rname", "Responsible mailbox (RNAME)", PASS,
                               f"Contact address: {user.replace(chr(92), '')}@{host}", references=refs("rfc1035-soa")))

    # Serial format
    s = str(soa.serial)
    date_ok = False
    if len(s) == 10:
        try:
            d = dt.date(int(s[:4]), int(s[4:6]), int(s[6:8]))
            date_ok = True
            if d > dt.date.today() + dt.timedelta(days=1):
                out.append(CheckResult(
                    "soa-serial-format", "Serial number format", WARN,
                    f"Serial {s} is in YYYYMMDDnn format but the date is in the future.",
                    recommendation="Future-dated serials cannot be 'undone' without serial-number arithmetic. "
                                   "Use today's date when incrementing.",
                    references=refs("rfc1912-soa", "rfc1982"),
                ))
                date_ok = None
        except ValueError:
            pass
    if date_ok:
        out.append(CheckResult("soa-serial-format", "Serial number format", PASS,
                               f"Serial {s} uses the recommended YYYYMMDDnn format.", references=refs("rfc1912-soa")))
    elif date_ok is False:
        out.append(CheckResult(
            "soa-serial-format", "Serial number format", INFO,
            f"Serial {s} is not in YYYYMMDDnn format.",
            recommendation="Any increasing number works (many providers use timestamps or counters); "
                           "YYYYMMDDnn is merely the convention recommended by RFC 1912.",
            references=refs("rfc1912-soa", "rfc1982"),
        ))

    # Timers – ranges from RFC 1912 §2.2 and RIPE-203
    def timer(key, title, value, ok, rec):
        out.append(CheckResult(
            f"soa-{key}", title, PASS if ok else WARN,
            f"{title} is {_fmt(value)}" + ("." if ok else " – outside the recommended range."),
            recommendation=None if ok else rec, references=refs("rfc1912-soa", "ripe203"),
        ))

    timer("refresh", "SOA REFRESH", soa.refresh, 1200 <= soa.refresh <= 86400,
          "Use a value between 1200 s (20 min) and 86400 s (1 day); RIPE-203 suggests 86400 s for stable zones. "
          "With NOTIFY in place, longer values are safe.")
    timer("retry", "SOA RETRY", soa.retry, 120 <= soa.retry < soa.refresh,
          "RETRY should be lower than REFRESH, typically 120–7200 s (RIPE-203 suggests 7200 s).")
    timer("expire", "SOA EXPIRE", soa.expire,
          604800 <= soa.expire <= 3628800 and soa.expire > soa.refresh + soa.retry,
          "Use 1–6 weeks (604800–3628800 s); RFC 1912 suggests 2–4 weeks and RIPE-203 1000 hours (3600000 s). "
          "Too small and secondaries drop the zone during a primary outage.")
    timer("minimum", "SOA MINIMUM (negative caching TTL)", soa.minimum, 300 <= soa.minimum <= 86400,
          "The MINIMUM field is the negative-caching TTL (RFC 2308). Use 300–86400 s; 3600 s is a common choice. "
          "Very low values increase query load; very high values delay new records becoming visible.")
    out[-1].references = refs("rfc2308", "ripe203")
    return out
