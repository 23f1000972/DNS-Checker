"""Normalisation and validation of user-supplied domain names."""
from __future__ import annotations

import ipaddress
import re

import dns.name

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class InvalidDomain(ValueError):
    pass


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_domain(raw: str) -> str:
    """Turn user input (URL, e-mail, mixed case, IDN …) into an ASCII domain name."""
    if raw is None:
        raise InvalidDomain("Please enter a domain name.")
    s = raw.strip().lower()
    if not s:
        raise InvalidDomain("Please enter a domain name.")
    if "://" in s:
        s = s.split("://", 1)[1]
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if _is_ip(s):
        raise InvalidDomain("IP addresses are not supported – enter a domain name such as example.com.")
    s = s.split(":", 1)[0].rstrip(".")
    if _is_ip(s):
        raise InvalidDomain("IP addresses are not supported – enter a domain name such as example.com.")
    if not s:
        raise InvalidDomain("Please enter a domain name.")
    try:
        s = dns.name.from_unicode(s).to_text(omit_final_dot=True)
    except Exception as exc:  # dns.name raises several exception types
        raise InvalidDomain(f"'{raw.strip()}' is not a valid domain name.") from exc
    if len(s) > 253:
        raise InvalidDomain("Domain names may be at most 253 characters long.")
    labels = s.split(".")
    if len(labels) < 2:
        raise InvalidDomain("Enter a fully-qualified domain name, e.g. example.com.")
    for label in labels:
        if not _LABEL.match(label):
            raise InvalidDomain(f"'{raw.strip()}' is not a valid domain name (bad label '{label}').")
    if labels[-1].isdigit():
        raise InvalidDomain("The top-level domain cannot be numeric.")
    return s
