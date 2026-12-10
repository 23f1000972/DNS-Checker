"""DNSSEC and CAA checks."""
from __future__ import annotations

import time

import dns.dnssec
import dns.name
import dns.rdatatype

from ..context import Context
from ..limits import MAX_DNSSEC_RRS
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs

DEPRECATED_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 12: "ECC-GOST"}


def _rrsets(resp, rdtype, name):
    rr = sig = None
    for rrset in resp.answer:
        if rrset.name != name:
            continue
        if rrset.rdtype == rdtype:
            rr = rrset
        elif rrset.rdtype == dns.rdatatype.RRSIG and rrset.covers == rdtype:
            sig = rrset
    return rr, sig


def check_dnssec(ctx: Context) -> list[CheckResult]:
    c = ctx.client
    name = dns.name.from_text(ctx.domain)
    R = lambda *k: refs("rfc4033", "rfc4035", "rfc9364", *k)  # noqa: E731
    ds = c.lookup(ctx.domain, "DS").records
    ip = ctx.authoritative_ip()
    dnskey = sig = None
    if ip:
        r = c.query(ctx.domain, "DNSKEY", ip, want_dnssec=True)
        if r.response is not None:
            dnskey, sig = _rrsets(r.response, dns.rdatatype.DNSKEY, name)

    if not ds and not dnskey:
        return [CheckResult(
            "dnssec", "DNSSEC", WARN, "The zone is not signed with DNSSEC.",
            recommendation="Enable DNSSEC signing at your DNS provider, then publish the DS record it gives you "
                           "at your registrar. DNSSEC protects resolvers against forged/poisoned answers.",
            references=R())]
    if dnskey and not ds:
        return [CheckResult(
            "dnssec", "DNSSEC", WARN,
            "The zone publishes DNSKEY records but the parent has no DS record – the chain of trust is incomplete.",
            [k.to_text()[:90] + "…" for k in dnskey],
            "Add the DS record (from your DNS provider) at your registrar to complete the chain of trust.",
            R("rfc4034"))]
    if ds and not dnskey:
        return [CheckResult(
            "dnssec", "DNSSEC", FAIL,
            "The parent publishes a DS record but the zone serves no DNSKEY – validating resolvers will "
            "treat the domain as BOGUS and fail to resolve it.",
            [d.to_text() for d in ds],
            "Urgent: either re-enable DNSSEC signing on your nameservers or remove the DS record at your registrar.",
            R("rfc4034"))]

    out: list[CheckResult] = []
    # KeyTrap guard (CVE-2023-50387): many keys/signatures – or colliding key tags – make
    # validation cost explode. Real zones have a handful; refuse to validate beyond the cap.
    tags = [dns.dnssec.key_id(k) for k in dnskey]
    if len(dnskey) > MAX_DNSSEC_RRS or len(ds) > MAX_DNSSEC_RRS or (sig is not None and len(sig) > MAX_DNSSEC_RRS) \
            or len(tags) != len(set(tags)):
        return [CheckResult(
            "dnssec-limits", "DNSSEC", WARN,
            "The zone publishes an unusually large or ambiguous DNSKEY/RRSIG set; validation was skipped.",
            [f"{len(dnskey)} DNSKEY, {len(ds)} DS, {len(sig) if sig is not None else 0} RRSIG over DNSKEY",
             "Duplicate key tags present" if len(tags) != len(set(tags)) else "No duplicate key tags"],
            f"Publish only the keys in use (typically 2–4). Validating resolvers may refuse zones with many keys "
            f"or colliding key tags. This checker validates at most {MAX_DNSSEC_RRS} of each.",
            R("rfc4034"))]

    # DS ↔ DNSKEY match
    matched = []
    for d in ds:
        for k in dnskey:
            try:
                if dns.dnssec.make_ds(name, k, d.digest_type) == d:
                    matched.append(f"DS key tag {d.key_tag} (alg {d.algorithm}, digest {d.digest_type}) matches DNSKEY")
            except Exception:
                pass
    if not matched:
        out.append(CheckResult(
            "dnssec-ds", "DS matches DNSKEY", FAIL,
            "No DS record at the parent matches any DNSKEY in the zone – the domain is BOGUS for validating resolvers.",
            [f"DS: {d.to_text()}" for d in ds] + [f"DNSKEY tag {dns.dnssec.key_id(k)} alg {k.algorithm}" for k in dnskey],
            "Replace the DS at your registrar with the one matching the zone's current key-signing key (KSK).",
            R("rfc4034"),
        ))
    else:
        out.append(CheckResult("dnssec-ds", "DS matches DNSKEY", PASS,
                               "The parent DS record matches a DNSKEY in the zone (chain of trust intact).",
                               matched, references=R("rfc4034")))

    # Signature validation
    keys = {name: dnskey}
    problems, okd = [], []
    if sig is None:
        problems.append("DNSKEY RRset is not signed")
    else:
        try:
            dns.dnssec.validate(dnskey, sig, keys)
            okd.append("DNSKEY RRset signature valid")
        except Exception as exc:
            problems.append(f"DNSKEY RRSIG: {exc}")
    r = c.query(ctx.domain, "SOA", ip, want_dnssec=True)
    if r.response is not None:
        soa, ssig = _rrsets(r.response, dns.rdatatype.SOA, name)
        if ssig is not None and len(ssig) > MAX_DNSSEC_RRS:
            problems.append(f"SOA has {len(ssig)} signatures – too many to validate safely")
        elif soa is None or ssig is None:
            problems.append("SOA RRset is not signed")
        else:
            try:
                dns.dnssec.validate(soa, ssig, keys)
                okd.append("SOA RRset signature valid")
                exp = min(s.expiration for s in ssig)
                days = (exp - time.time()) / 86400
                okd.append(f"SOA signature expires in {days:.1f} days")
            except Exception as exc:
                problems.append(f"SOA RRSIG: {exc}")
    out.append(CheckResult(
        "dnssec-sig", "DNSSEC signatures", FAIL if problems else PASS,
        "DNSSEC signatures failed validation." if problems else "DNSSEC signatures validate correctly.",
        problems + okd,
        "Check the signer on your primary nameserver: signatures must be valid, made with a published key and "
        "renewed before expiry." if problems else None,
        R("rfc4035"),
    ))

    algs = sorted({k.algorithm for k in dnskey})
    bad = [f"{DEPRECATED_ALGS[a]} ({a})" for a in algs if a in DEPRECATED_ALGS]
    sha1_ds = [d for d in ds if d.digest_type == 1]
    names = ", ".join(f"{dns.dnssec.algorithm_to_text(a)} ({a})" for a in algs)
    if bad or (sha1_ds and len(sha1_ds) == len(ds)):
        out.append(CheckResult(
            "dnssec-alg", "DNSSEC algorithms", WARN,
            "The zone uses deprecated DNSSEC algorithms or SHA-1 DS digests.",
            ([f"Deprecated signing algorithm: {b}" for b in bad] +
             (["DS uses SHA-1 digest (type 1)"] if sha1_ds else [])),
            "Roll over to ECDSAP256SHA256 (13) or ED25519 (15) and publish SHA-256 (type 2) DS records.",
            refs("rfc8624"),
        ))
    else:
        out.append(CheckResult("dnssec-alg", "DNSSEC algorithms", PASS, f"Algorithms in use: {names}.",
                               references=refs("rfc8624")))
    return out


def check_caa(ctx: Context) -> list[CheckResult]:
    lk = ctx.client.lookup(ctx.domain, "CAA")
    if not lk.ok:
        return [CheckResult(
            "caa", "CAA records", INFO, "No CAA records – any certificate authority may issue certificates for this domain.",
            recommendation=f"Publish CAA records naming only the CAs you use, e.g. '{ctx.domain}. CAA 0 issue \"letsencrypt.org\"' "
                           f"and optionally an iodef contact.",
            references=refs("rfc8659"))]
    bad = [r.to_text() for r in lk.records if r.tag.decode().lower() not in ("issue", "issuewild", "iodef", "contactemail", "contactphone", "issuevmc", "issuemail")]
    return [CheckResult(
        "caa", "CAA records", WARN if bad else PASS,
        "Some CAA records use unknown tags." if bad else "CAA records restrict which CAs may issue certificates.",
        bad or lk.texts(), "Check the spelling of CAA tags (issue, issuewild, iodef)." if bad else None,
        refs("rfc8659"))]


def run(ctx: Context) -> list[CheckResult]:
    return check_dnssec(ctx) + check_caa(ctx)
