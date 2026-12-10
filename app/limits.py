"""Operator-tunable limits. Every value can be overridden with an environment variable.

These caps exist because the records being checked are controlled by whoever owns the
domain – including attackers – so every loop over them must be bounded.
"""
from __future__ import annotations

import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _flag(name: str, default: bool) -> bool:
    return os.getenv(name, "1" if default else "0").strip().lower() in ("1", "true", "yes", "on")


# Per-check fan-out caps
MAX_NS = _int("DNSCHECK_MAX_NS", 13)               # nameservers probed
MAX_MX = _int("DNSCHECK_MAX_MX", 10)               # MX hosts examined
MAX_SPF_RECORDS = _int("DNSCHECK_MAX_SPF_RECORDS", 20)  # SPF records fetched while following includes
MAX_DMARC_RUA = _int("DNSCHECK_MAX_DMARC_RUA", 5)  # external report destinations verified
MAX_DNSSEC_RRS = _int("DNSCHECK_MAX_DNSSEC_RRS", 16)  # DNSKEYs / RRSIGs we are willing to validate
HTTP_MAX_BYTES = 64 * 1024
HTTP_DEADLINE = 8.0      # seconds, total, for the MTA-STS fetch
SMTP_DEADLINE = 20.0     # seconds, total, per SMTP session

# Request-level protections
CACHE_TTL = _int("DNSCHECK_CACHE_TTL", 300)
CACHE_MAX = _int("DNSCHECK_CACHE_MAX", 500)
RATE_LIMIT = _int("DNSCHECK_RATE_LIMIT", 10)        # fresh checks per client per minute
GLOBAL_RATE = _int("DNSCHECK_GLOBAL_RATE", 60)      # fresh checks per minute, all clients
MAX_CLIENTS_TRACKED = _int("DNSCHECK_MAX_CLIENTS", 10000)
MAX_CONCURRENT = _int("DNSCHECK_MAX_CONCURRENT", 4)  # checks running at the same time
QUEUE_WAIT = 5.0                                     # seconds to wait for a free slot before 503

# Feature switches
SMTP_TESTS = _flag("DNSCHECK_SMTP_TESTS", True)
RELAY_TEST = _flag("DNSCHECK_RELAY_TEST", True)
DOCS = _flag("DNSCHECK_DOCS", False)
HSTS = _flag("DNSCHECK_HSTS", False)
