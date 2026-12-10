"""SPF, DMARC, DKIM, MTA-STS, TLS-RPT and BIMI checks."""
from __future__ import annotations

import base64
import fnmatch
import ipaddress
import re
import ssl
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from ..context import Context
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs
from ..resolver import DNSClient, Lookup
from .mx import get_mx, is_null_mx

DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "mail", "dkim",
    "smtp", "mx", "email", "key1", "key2", "sig1", "fm1", "fm2", "fm3", "protonmail", "protonmail2",
    "zoho", "mandrill", "20230601", "20221208", "20210112", "20161025", "s1024", "s2048", "dkim1", "smtpapi", "mxvault", "everlytickey1", "amazonses", "cm", "pm", "turbo-smtp",
]


def _records(c: DNSClient, name: str, prefix: str) -> tuple[list[str], Lookup]:
    lk = c.txt(name)
    recs = [t for t in DNSClient.txt_strings(lk) if t.lower().startswith(prefix.lower())]
    return recs, lk


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


# ----------------------------------------------------------------------- SPF
_SPF_MECH = re.compile(r"^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?:[:/](.*))?$", re.I)
_SPF_MOD = re.compile(r"^([a-z][a-z0-9_.-]*)=(.*)$", re.I)
LOOKUP_MECHS = {"include", "a", "mx", "ptr", "exists"}


def spf_lookups(c: DNSClient, record: str, domain: str, depth: int = 0, seen: set | None = None) -> dict:
    """Count DNS-querying terms recursively (RFC 7208 §4.6.4)."""
    seen = seen if seen is not None else set()
    res = {"count": 0, "void": 0, "errors": [], "tree": []}
    if depth > 10:
        res["errors"].append("include/redirect nesting too deep (loop?)")
        return res
    terms = record.split()[1:]
    for term in terms:
        m = _SPF_MECH.match(term)
        target = None
        if m:
            mech = m.group(2).lower()
            if mech in LOOKUP_MECHS:
                res["count"] += 1
            if mech == "include":
                target = m.group(3)
        else:
            mm = _SPF_MOD.match(term)
            if mm and mm.group(1).lower() == "redirect":
                res["count"] += 1
                target = mm.group(2)
        if not target or "%" in target:
            continue
        target = target.lower().rstrip(".")
        if target in seen:
            res["errors"].append(f"loop detected via {target}")
            continue
        seen.add(target)
        recs, lk = _records(c, target, "v=spf1")
        recs = [r for r in recs if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]
        if lk.status in ("NXDOMAIN", "NODATA") or (lk.status == "NOERROR" and not lk.records):
            res["void"] += 1
        if len(recs) != 1:
            res["errors"].append(f"{target}: {'no SPF record' if not recs else 'multiple SPF records'} (permerror)")
            continue
        sub = spf_lookups(c, recs[0], target, depth + 1, seen)
        res["count"] += sub["count"]
        res["void"] += sub["void"]
        res["errors"] += sub["errors"]
        res["tree"].append(f"{'  ' * depth}{target}: {sub['count']} nested lookup(s)")
        res["tree"] += sub["tree"]
    return res


def check_spf(ctx: Context, null_mx: bool) -> list[CheckResult]:
    c = ctx.client
    all_txt = DNSClient.txt_strings(c.txt(ctx.domain))
    recs = [t for t in all_txt if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]
    R = lambda *k: refs("rfc7208", *k)  # noqa: E731
    if not recs:
        rec = ("Publish 'v=spf1 -all' – this domain sends no mail (null MX), so declare that no host may send for it."
               if null_mx else
               "Publish a TXT record at the domain apex listing your sending services, e.g. "
               "'v=spf1 include:_spf.google.com ~all' (adapt to your provider) and end with '~all' or '-all'.")
        return [CheckResult("spf-present", "SPF record", FAIL, "No SPF record found.",
                            recommendation=rec, references=R("google-senders"))]
    if len(recs) > 1:
        return [CheckResult("spf-present", "SPF record", FAIL,
                            f"{len(recs)} SPF records found – this is a permanent error and SPF will fail.", recs,
                            "Merge all SPF records into a single 'v=spf1 …' TXT record.", R("rfc7208-single"))]
    rec = recs[0]
    out = [CheckResult("spf-present", "SPF record", PASS, "Exactly one SPF record found.", [rec], references=R())]

    terms = rec.split()[1:]
    invalid, ptr, after_all = [], False, []
    all_q = None
    redirect = False
    for t in terms:
        if all_q is not None:
            after_all.append(t)
        m = _SPF_MECH.match(t)
        if m:
            mech, val = m.group(2).lower(), m.group(3)
            if mech == "all":
                all_q = m.group(1) or "+"
            elif mech == "ptr":
                ptr = True
            elif mech in ("ip4", "ip6"):
                try:
                    net = ipaddress.ip_network(val or "", strict=False)
                    if (mech == "ip4") != (net.version == 4):
                        invalid.append(t)
                except ValueError:
                    invalid.append(t)
            elif mech in ("include", "exists") and not val:
                invalid.append(t)
            continue
        mm = _SPF_MOD.match(t)
        if mm:
            if mm.group(1).lower() == "redirect":
                redirect = True
            continue
        invalid.append(t)

    out.append(CheckResult(
        "spf-syntax", "SPF syntax", FAIL if invalid else PASS,
        "The SPF record contains invalid terms." if invalid else "All SPF terms are syntactically valid.", invalid,
        "Fix or remove the invalid terms – any syntax error causes a permerror and SPF fails for all mail." if invalid else None,
        R("rfc7208-syntax"),
    ))

    if all_q == "+":
        out.append(CheckResult("spf-all", "SPF 'all' policy", FAIL,
                               "'+all' authorises every host on the Internet to send mail as this domain.", [rec],
                               "Replace '+all' with '~all' (soft fail) or '-all' (hard fail).", R("rfc7208-all")))
    elif all_q == "?":
        out.append(CheckResult("spf-all", "SPF 'all' policy", WARN,
                               "'?all' (neutral) gives receivers no guidance about unauthorised senders.", [rec],
                               "Use '~all' while testing and '-all' once all senders are listed.", R("rfc7208-all")))
    elif all_q in ("~", "-"):
        out.append(CheckResult("spf-all", "SPF 'all' policy", PASS,
                               f"Record ends with '{all_q}all' ({'hard fail' if all_q == '-' else 'soft fail'}).",
                               references=R("rfc7208-all")))
    elif not redirect:
        out.append(CheckResult("spf-all", "SPF 'all' policy", WARN,
                               "The SPF record has no 'all' mechanism or redirect – unmatched senders get 'neutral'.", [rec],
                               "End the record with '~all' or '-all'.", R("rfc7208-all")))
    if after_all:
        out.append(CheckResult("spf-after-all", "Terms after 'all'", WARN,
                               "Mechanisms after 'all' are never evaluated.", after_all,
                               "Move these terms before 'all' or delete them.", R("rfc7208-all")))
    if ptr:
        out.append(CheckResult("spf-ptr", "Deprecated 'ptr' mechanism", WARN,
                               "The 'ptr' mechanism is slow, unreliable and should not be used.", [rec],
                               "Replace 'ptr' with explicit ip4:/ip6: or a: mechanisms.", R("rfc7208-ptr")))

    lk = spf_lookups(c, rec, ctx.domain, seen={ctx.domain})
    det = [f"Total DNS-querying terms: {lk['count']} (limit 10)", f"Void lookups: {lk['void']} (limit 2)"] + lk["tree"]
    if lk["count"] > 10 or lk["void"] > 2:
        out.append(CheckResult(
            "spf-lookups", "SPF DNS lookup limit", FAIL,
            "The SPF record exceeds the DNS lookup limits – receivers return permerror.", det + lk["errors"],
            "Reduce include:/a/mx/exists terms: remove unused services, replace 'a'/'mx' with ip4:/ip6: ranges, "
            "or use SPF flattening provided by your DNS host.", R("rfc7208-limits"),
        ))
    elif lk["errors"]:
        out.append(CheckResult("spf-lookups", "SPF includes", FAIL,
                               "Some included/redirected domains have broken SPF records.", lk["errors"] + det,
                               "Remove or correct the includes that do not resolve to exactly one SPF record.",
                               R("rfc7208-limits")))
    else:
        out.append(CheckResult("spf-lookups", "SPF DNS lookup limit", WARN if lk["count"] >= 9 else PASS,
                               f"{lk['count']} DNS lookups needed to evaluate SPF (max 10).", det,
                               "You are close to the 10-lookup limit; adding another service will break SPF." if lk["count"] >= 9 else None,
                               R("rfc7208-limits")))
    return out


# --------------------------------------------------------------------- DMARC
def check_dmarc(ctx: Context) -> list[CheckResult]:
    c = ctx.client
    recs, _ = _records(c, f"_dmarc.{ctx.domain}", "v=DMARC1")
    R = lambda *k: refs("rfc7489", *k)  # noqa: E731
    if not recs:
        return [CheckResult(
            "dmarc-present", "DMARC record", FAIL, f"No DMARC record at _dmarc.{ctx.domain}.",
            recommendation=f"Publish a TXT record at _dmarc.{ctx.domain}, starting with monitoring: "
                           f"'v=DMARC1; p=none; rua=mailto:dmarc-reports@{ctx.domain}', then move to "
                           "p=quarantine and p=reject once SPF/DKIM alignment is confirmed.",
            references=R("rfc7489-record", "google-senders", "yahoo-senders"))]
    if len(recs) > 1:
        return [CheckResult("dmarc-present", "DMARC record", FAIL,
                            "Multiple DMARC records found – receivers will ignore DMARC entirely.", recs,
                            "Keep exactly one v=DMARC1 record.", R("rfc7489-record"))]
    rec = recs[0]
    tags = parse_tags(rec)
    out = [CheckResult("dmarc-present", "DMARC record", PASS, "DMARC record found.", [rec], references=R("rfc7489-record"))]

    p = tags.get("p", "").lower()
    if p not in ("none", "quarantine", "reject"):
        out.append(CheckResult("dmarc-policy", "DMARC policy", FAIL,
                               f"Missing or invalid 'p' tag ('{tags.get('p', '')}').", [rec],
                               "Add 'p=none', 'p=quarantine' or 'p=reject' directly after 'v=DMARC1;'.", R("rfc7489-record")))
    elif p == "none":
        out.append(CheckResult("dmarc-policy", "DMARC policy", WARN,
                               "Policy is 'none' – reports are collected but spoofed mail is not blocked.",
                               recommendation="After reviewing aggregate reports and fixing legitimate senders, "
                                              "move to 'p=quarantine' and then 'p=reject'.",
                               references=R("rfc7489-record")))
    else:
        out.append(CheckResult("dmarc-policy", "DMARC policy", PASS, f"Policy is '{p}'.", references=R("rfc7489-record")))

    sp = tags.get("sp", "").lower()
    if sp and sp not in ("none", "quarantine", "reject"):
        out.append(CheckResult("dmarc-sp", "DMARC subdomain policy", FAIL, f"Invalid 'sp' value '{sp}'.",
                               recommendation="Use none, quarantine or reject.", references=R("rfc7489-record")))
    elif sp == "none" and p in ("quarantine", "reject"):
        out.append(CheckResult("dmarc-sp", "DMARC subdomain policy", WARN,
                               "Subdomains are excluded from enforcement (sp=none) – attackers can spoof any subdomain.",
                               recommendation="Remove 'sp=none' or set it to quarantine/reject.", references=R("rfc7489-record")))

    pct = tags.get("pct")
    if pct and pct != "100":
        out.append(CheckResult("dmarc-pct", "DMARC percentage", WARN,
                               f"pct={pct}: the policy is applied to only part of failing mail.",
                               recommendation="Raise pct to 100 (or remove the tag) once you are confident.",
                               references=R("rfc7489-record")))

    rua = tags.get("rua", "")
    if not rua:
        out.append(CheckResult("dmarc-rua", "DMARC aggregate reports", WARN,
                               "No 'rua' address – you receive no reports about who sends mail as your domain.",
                               recommendation=f"Add 'rua=mailto:dmarc@{ctx.domain}' (or a DMARC reporting service).",
                               references=R("rfc7489-record")))
    else:
        addrs = [a.strip() for a in rua.split(",")]
        unauth = []
        for a in addrs:
            m = re.match(r"mailto:[^@]+@([^!\s]+)", a, re.I)
            if not m:
                unauth.append(f"{a} (not a mailto: URI)")
                continue
            dest = m.group(1).lower().rstrip(".")
            if dest == ctx.domain or dest.endswith("." + ctx.domain) or ctx.domain.endswith("." + dest):
                continue
            ok, _ = _records(c, f"{ctx.domain}._report._dmarc.{dest}", "v=DMARC1")
            if not ok:
                unauth.append(f"{a}: {dest} has no {ctx.domain}._report._dmarc.{dest} authorisation record")
        out.append(CheckResult(
            "dmarc-rua", "DMARC aggregate reports", WARN if unauth else PASS,
            "Some report destinations are invalid or not authorised." if unauth else "Aggregate reports are sent to: " + rua,
            unauth,
            "External report destinations must publish a TXT record '<yourdomain>._report._dmarc.<theirdomain>' "
            "containing 'v=DMARC1'. Ask your reporting provider to add it." if unauth else None,
            R("rfc7489-report"),
        ))
    return out


# ---------------------------------------------------------------------- DKIM
def _dkim_key_bits(p: str) -> int | None:
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(base64.b64decode(p + "=" * (-len(p) % 4)))
        return getattr(key, "key_size", None)
    except Exception:
        return None


def check_dkim(ctx: Context) -> list[CheckResult]:
    c = ctx.client

    def probe(sel):
        recs = DNSClient.txt_strings(c.txt(f"{sel}._domainkey.{ctx.domain}"))
        recs = [r for r in recs if "p=" in r.replace(" ", "")]
        return sel, recs

    with ThreadPoolExecutor(max_workers=10) as pool:
        found = [(s, r) for s, r in pool.map(probe, DKIM_SELECTORS) if r]
    if not found:
        return [CheckResult(
            "dkim", "DKIM keys", INFO,
            f"No DKIM key found among {len(DKIM_SELECTORS)} common selectors. "
            "DKIM selectors cannot be listed via DNS, so a custom selector may still exist.",
            recommendation="Enable DKIM signing with your mail provider and publish its public key at "
                           "<selector>._domainkey.<domain>. Check a received message's DKIM-Signature header (s= tag) "
                           "to find your selector.",
            references=refs("rfc6376-key", "google-senders"))]
    out = []
    for sel, recs in found:
        tags = parse_tags(recs[0].replace(" ", ""))
        p = tags.get("p", "")
        k = tags.get("k", "rsa").lower()
        name = f"{sel}._domainkey.{ctx.domain}"
        if not p:
            out.append(CheckResult(f"dkim-{sel}", f"DKIM selector '{sel}'", INFO,
                                   "Key is revoked (empty p=).", [name], references=refs("rfc6376-key")))
            continue
        bits = _dkim_key_bits(p) if k == "rsa" else None
        if k == "ed25519":
            status, summary, rec = PASS, "Ed25519 key published.", None
        elif bits is None:
            status, summary, rec = WARN, "Key could not be parsed.", "Re-publish the public key exactly as your provider supplies it (base64, no line breaks inside strings)."
        elif bits < 1024:
            status, summary, rec = FAIL, f"RSA key is only {bits} bits – verifiers must reject keys under 1024 bits.", "Generate a new 2048-bit RSA key and rotate the selector."
        elif bits < 2048:
            status, summary, rec = WARN, f"RSA key is {bits} bits.", "Rotate to a 2048-bit RSA key (RFC 8301 recommends at least 2048 bits for signers)."
        else:
            status, summary, rec = PASS, f"RSA key is {bits} bits.", None
        out.append(CheckResult(f"dkim-{sel}", f"DKIM selector '{sel}'", status, summary,
                               [name, recs[0][:200] + ("…" if len(recs[0]) > 200 else "")], rec,
                               refs("rfc6376-key", "rfc8301")))
    return out


# ------------------------------------------------------- MTA-STS / TLS-RPT / BIMI
def fetch_mta_sts_policy(domain: str, timeout: float = 6) -> tuple[str | None, str | None]:
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "dns-checker"})
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            if r.status != 200:
                return None, f"HTTP {r.status}"
            return r.read(65536).decode("utf-8", errors="replace"), None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {getattr(exc, 'reason', exc)}"


def check_mta_sts(ctx: Context, mx_hosts: list[str]) -> list[CheckResult]:
    c = ctx.client
    out = []
    recs, _ = _records(c, f"_mta-sts.{ctx.domain}", "v=STSv1")
    if not recs:
        out.append(CheckResult(
            "mta-sts", "MTA-STS", INFO, "No MTA-STS policy published.",
            recommendation="Optional but recommended: publish an MTA-STS policy so senders require TLS with a valid "
                           f"certificate. Add TXT '_mta-sts.{ctx.domain}' = 'v=STSv1; id=<timestamp>' and serve "
                           f"https://mta-sts.{ctx.domain}/.well-known/mta-sts.txt.",
            references=refs("rfc8461")))
    else:
        policy, err = fetch_mta_sts_policy(ctx.domain)
        if policy is None:
            out.append(CheckResult(
                "mta-sts", "MTA-STS", FAIL, "An MTA-STS TXT record exists but the policy file could not be fetched.",
                [recs[0], f"https://mta-sts.{ctx.domain}/.well-known/mta-sts.txt: {err}"],
                "Serve the policy over HTTPS with a valid certificate for mta-sts.<domain>, or remove the TXT record.",
                refs("rfc8461")))
        else:
            fields: dict[str, list[str]] = {}
            for line in policy.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    fields.setdefault(k.strip().lower(), []).append(v.strip())
            mode = (fields.get("mode") or [""])[0].lower()
            patterns = fields.get("mx", [])
            uncovered = [h for h in mx_hosts if not any(fnmatch.fnmatch(h, p.lower()) for p in patterns)]
            det = [recs[0]] + [f"{k}: {', '.join(v)}" for k, v in fields.items()]
            if (fields.get("version") or [""])[0] != "STSv1" or mode not in ("enforce", "testing", "none"):
                status, summary, rec = FAIL, "The MTA-STS policy file is malformed.", "The policy must contain 'version: STSv1', a valid 'mode', 'mx' lines and 'max_age'."
            elif uncovered and mode != "none":
                status, summary, rec = FAIL, "Some MX hosts are not covered by the MTA-STS policy – mail to them will fail in enforce mode.", "Add 'mx:' lines covering: " + ", ".join(uncovered)
            elif mode == "enforce":
                status, summary, rec = PASS, "MTA-STS policy is in enforce mode.", None
            else:
                status, summary, rec = WARN, f"MTA-STS policy is in '{mode}' mode (not enforced).", "Switch to 'mode: enforce' after verifying TLS-RPT reports show no failures."
            out.append(CheckResult("mta-sts", "MTA-STS", status, summary, det, rec, refs("rfc8461")))

    tls, _ = _records(c, f"_smtp._tls.{ctx.domain}", "v=TLSRPTv1")
    if tls:
        out.append(CheckResult("tls-rpt", "SMTP TLS reporting (TLS-RPT)", PASS, "TLS-RPT record found.", tls,
                               references=refs("rfc8460")))
    else:
        out.append(CheckResult("tls-rpt", "SMTP TLS reporting (TLS-RPT)", INFO, "No TLS-RPT record.",
                               recommendation=f"Publish TXT '_smtp._tls.{ctx.domain}' = 'v=TLSRPTv1; "
                                              f"rua=mailto:tls-reports@{ctx.domain}' to receive TLS failure reports.",
                               references=refs("rfc8460")))

    bimi, _ = _records(c, f"default._bimi.{ctx.domain}", "v=BIMI1")
    out.append(CheckResult("bimi", "BIMI", PASS if bimi else INFO,
                           "BIMI record found." if bimi else "No BIMI record (optional brand logo in inboxes; requires DMARC enforcement).",
                           bimi, references=refs("bimi")))
    return out


def run(ctx: Context) -> list[CheckResult]:
    mx, _ = get_mx(ctx)
    null = is_null_mx(mx)
    out = check_spf(ctx, null) + check_dmarc(ctx)
    if not null:
        out += check_dkim(ctx)
        if mx:
            out += check_mta_sts(ctx, [h for _, h in mx])
    return out
