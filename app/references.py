"""Central catalogue of links to protocol specifications and official guidance.

Every check cites references by key so that URLs stay consistent across the report.
"""
from __future__ import annotations

from .models import Reference


def _rfc(num: int, section: str | None = None) -> str:
    url = f"https://www.rfc-editor.org/rfc/rfc{num}.html"
    return f"{url}#section-{section}" if section else url


_REFS: dict[str, tuple[str, str]] = {
    # Core DNS
    "rfc1034": ("RFC 1034 – Domain Names: Concepts and Facilities", _rfc(1034)),
    "rfc1034-zonecut": ("RFC 1034 §4.2.1 – Zones, delegation and glue", _rfc(1034, "4.2.1")),
    "rfc1034-cname": ("RFC 1034 §3.6.2 – Aliases and canonical names", _rfc(1034, "3.6.2")),
    "rfc1035-soa": ("RFC 1035 §3.3.13 – SOA RDATA format", _rfc(1035, "3.3.13")),
    "rfc1123-names": ("RFC 1123 §2.1 – Host names and numbers", _rfc(1123, "2.1")),
    "rfc1912": ("RFC 1912 – Common DNS Operational and Configuration Errors", _rfc(1912)),
    "rfc1912-soa": ("RFC 1912 §2.2 – SOA records", _rfc(1912, "2.2")),
    "rfc1912-ptr": ("RFC 1912 §2.1 – Inconsistent, missing, or bad data (PTR)", _rfc(1912, "2.1")),
    "rfc1912-cname": ("RFC 1912 §2.4 – CNAME records", _rfc(1912, "2.4")),
    "rfc1982": ("RFC 1982 – Serial Number Arithmetic", _rfc(1982)),
    "rfc2181-nsmx": ("RFC 2181 §10.3 – MX and NS records must not point to an alias", _rfc(2181, "10.3")),
    "rfc2181-auth": ("RFC 2181 §6.1 – Zone authority", _rfc(2181, "6.1")),
    "rfc2182": ("RFC 2182 (BCP 16) – Selection and Operation of Secondary DNS Servers", _rfc(2182)),
    "rfc2182-diversity": ("RFC 2182 §3.1 – Selecting secondary servers (diversity)", _rfc(2182, "3.1")),
    "rfc2182-count": ("RFC 2182 §5 – How many secondaries?", _rfc(2182, "5")),
    "rfc2308": ("RFC 2308 §5 – Negative caching (SOA MINIMUM)", _rfc(2308, "5")),
    "rfc3596": ("RFC 3596 – DNS Extensions to Support IPv6", _rfc(3596)),
    "rfc5358": ("RFC 5358 (BCP 140) – Preventing Use of Recursive Nameservers in Reflector Attacks", _rfc(5358)),
    "rfc6890": ("RFC 6890 – Special-Purpose IP Address Registries", _rfc(6890)),
    "rfc7766": ("RFC 7766 – DNS Transport over TCP", _rfc(7766)),
    "rfc8906": ("RFC 8906 – Failure to Communicate (non-responding servers)", _rfc(8906)),
    "ripe203": ("RIPE-203 – Recommendations for DNS SOA Values", "https://www.ripe.net/publications/docs/ripe-203/"),
    # DNSSEC / CAA
    "rfc4033": ("RFC 4033 – DNS Security Introduction and Requirements", _rfc(4033)),
    "rfc4034": ("RFC 4034 – Resource Records for DNSSEC", _rfc(4034)),
    "rfc4035": ("RFC 4035 – Protocol Modifications for DNSSEC", _rfc(4035)),
    "rfc9364": ("RFC 9364 (BCP 237) – DNS Security Extensions", _rfc(9364)),
    "rfc8624": ("RFC 8624 – Algorithm Implementation Requirements for DNSSEC", _rfc(8624)),
    "rfc8659": ("RFC 8659 – DNS Certification Authority Authorization (CAA)", _rfc(8659)),
    # Mail transport
    "rfc5321-mx": ("RFC 5321 §5.1 – Locating the target host (MX)", _rfc(5321, "5.1")),
    "rfc5321": ("RFC 5321 – Simple Mail Transfer Protocol", _rfc(5321)),
    "rfc5321-greeting": ("RFC 5321 §4.3.1 – Sequencing overview (220 greeting)", _rfc(5321, "4.3.1")),
    "rfc7505": ("RFC 7505 – A \"Null MX\" No Service Resource Record", _rfc(7505)),
    "rfc3207": ("RFC 3207 – SMTP Service Extension for Secure SMTP over TLS (STARTTLS)", _rfc(3207)),
    "rfc2505": ("RFC 2505 (BCP 30) – Anti-Spam Recommendations for SMTP MTAs", _rfc(2505)),
    "rfc7672": ("RFC 7672 – SMTP Security via Opportunistic DANE TLS", _rfc(7672)),
    "rfc8461": ("RFC 8461 – SMTP MTA Strict Transport Security (MTA-STS)", _rfc(8461)),
    "rfc8460": ("RFC 8460 – SMTP TLS Reporting (TLS-RPT)", _rfc(8460)),
    # Mail authentication
    "rfc7208": ("RFC 7208 – Sender Policy Framework (SPF)", _rfc(7208)),
    "rfc7208-single": ("RFC 7208 §3.2 – Multiple SPF records", _rfc(7208, "3.2")),
    "rfc7208-limits": ("RFC 7208 §4.6.4 – DNS lookup limits", _rfc(7208, "4.6.4")),
    "rfc7208-all": ("RFC 7208 §5.1 – The \"all\" mechanism", _rfc(7208, "5.1")),
    "rfc7208-ptr": ("RFC 7208 §5.5 – \"ptr\" (do not use)", _rfc(7208, "5.5")),
    "rfc7208-syntax": ("RFC 7208 §4.6.1 – Term evaluation / record syntax", _rfc(7208, "4.6.1")),
    "rfc7489": ("RFC 7489 – DMARC", _rfc(7489)),
    "rfc7489-record": ("RFC 7489 §6.3 – DMARC record format", _rfc(7489, "6.3")),
    "rfc7489-report": ("RFC 7489 §7.1 – Verifying external report destinations", _rfc(7489, "7.1")),
    "rfc6376": ("RFC 6376 – DomainKeys Identified Mail (DKIM)", _rfc(6376)),
    "rfc6376-key": ("RFC 6376 §3.6.1 – DKIM key record (_domainkey)", _rfc(6376, "3.6.1")),
    "rfc8301": ("RFC 8301 – Cryptographic Algorithm and Key Usage Update to DKIM", _rfc(8301)),
    "bimi": ("BIMI Group – Implementation guide", "https://bimigroup.org/implementation-guide/"),
    "google-senders": ("Google – Email sender guidelines", "https://support.google.com/a/answer/81126"),
    "yahoo-senders": ("Yahoo – Sender best practices", "https://senders.yahooinc.com/best-practices/"),
}


def refs(*keys: str) -> list[Reference]:
    return [Reference(*_REFS[k]) for k in keys]
