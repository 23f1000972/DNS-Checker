"""Egress guard: decides which IP addresses the checker may connect to.

DNS-Checker connects to hosts named by the domain being checked (nameservers, MX hosts,
the MTA-STS web server). Those records are attacker-controlled, so without this guard
the app could be used to reach loopback, private networks or cloud metadata services
(server-side request forgery). Every outbound connection MUST call `is_allowed_target`.
"""
from __future__ import annotations

import ipaddress
import os

_DEFAULT_BLOCKED = "169.254.0.0/16,fd00:ec2::/32,100.100.100.200/32,fe80::/10"


def _blocked_nets() -> list:
    nets = []
    for part in os.getenv("DNSCHECK_BLOCKED_NETS", _DEFAULT_BLOCKED).split(","):
        part = part.strip()
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass
    return nets


BLOCKED_NETS = _blocked_nets()


def is_allowed_target(ip: str) -> bool:
    """True only for globally routable unicast addresses outside the blocklist."""
    try:
        addr = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if not addr.is_global or addr.is_multicast:
        return False
    return not any(addr in net for net in BLOCKED_NETS if net.version == addr.version)


REFUSED = "skipped: non-public address"
