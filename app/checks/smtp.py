"""Live checks against the domain's SMTP servers (port 25)."""
from __future__ import annotations

import datetime as dt
import smtplib
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from ..context import Context
from ..limits import RELAY_TEST, SMTP_DEADLINE, SMTP_TESTS
from ..netguard import is_allowed_target
from ..models import FAIL, INFO, PASS, WARN, CheckResult
from ..references import refs
from .mx import get_mx, is_null_mx

EHLO_NAME = "dns-checker.invalid"
RELAY_FROM = "dns-checker@example.org"
RELAY_TO = "relay-test@example.net"
TIMEOUT = 8
MAX_HOSTS = 3


@dataclass
class SMTPProbe:
    host: str
    ip: str
    connected: bool = False
    error: str | None = None
    banner: str = ""
    banner_code: int | None = None
    ehlo_ok: bool = False
    extensions: list[str] = field(default_factory=list)
    starttls: bool = False
    tls_ok: bool | None = None
    tls_error: str | None = None
    tls_version: str | None = None
    cert_expires: dt.datetime | None = None
    relay_code: int | None = None
    relay_msg: str = ""


class _DeadlineSMTP(smtplib.SMTP):
    """smtplib.SMTP with an overall session deadline.

    Socket timeouts only bound each individual read, so a hostile server could trickle a
    multi-line reply forever. Every reply read checks the session deadline.
    """

    def __init__(self, deadline: float):
        super().__init__(timeout=TIMEOUT)
        self._deadline = deadline

    def getreply(self):
        if time.monotonic() > self._deadline:
            raise smtplib.SMTPServerDisconnected("session deadline exceeded")
        return super().getreply()


def _close(s: smtplib.SMTP) -> None:
    try:
        s.quit()
    except Exception:
        try:
            s.close()
        except Exception:
            pass


def _tls_session(p: SMTPProbe) -> None:
    """Connection 1: greeting, EHLO, STARTTLS and certificate verification."""
    s = _DeadlineSMTP(time.monotonic() + SMTP_DEADLINE)
    try:
        code, msg = s.connect(p.ip, 25)
        p.connected = True
        p.banner_code, p.banner = code, msg.decode(errors="replace")
        s._host = p.host  # verify certificate / SNI against the MX host name, not the IP
        code, _ = s.ehlo(EHLO_NAME)
        p.ehlo_ok = code == 250
        p.extensions = sorted(s.esmtp_features)
        p.starttls = s.has_extn("starttls")
        if p.starttls:
            try:
                s.starttls(context=ssl.create_default_context())
                p.tls_ok = True
                p.tls_version = s.sock.version()
                cert = s.sock.getpeercert()
                if cert and cert.get("notAfter"):
                    p.cert_expires = dt.datetime.fromtimestamp(
                        ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
            except ssl.SSLCertVerificationError as exc:
                p.tls_ok = False
                p.tls_error = exc.verify_message or str(exc)
            except (ssl.SSLError, smtplib.SMTPException, OSError) as exc:
                p.tls_ok = False
                p.tls_error = str(exc) or type(exc).__name__
    except (socket.timeout, TimeoutError):
        p.error = "connection timed out"
    except ConnectionRefusedError:
        p.error = "connection refused"
    except (OSError, smtplib.SMTPException) as exc:
        p.error = str(exc) or type(exc).__name__
    finally:
        _close(s)


def _relay_session(p: SMTPProbe) -> None:
    """Connection 2: open-relay test. Sends MAIL FROM / RCPT TO only – never DATA."""
    s = _DeadlineSMTP(time.monotonic() + SMTP_DEADLINE)
    try:
        s.connect(p.ip, 25)
        s.ehlo(EHLO_NAME)
        mcode, _ = s.mail(RELAY_FROM)
        if mcode == 250:
            rcode, rmsg = s.rcpt(RELAY_TO)
            p.relay_code, p.relay_msg = rcode, rmsg.decode(errors="replace")
        s.rset()
    except (OSError, smtplib.SMTPException):
        pass
    finally:
        _close(s)


def probe(host: str, ip: str) -> SMTPProbe:
    p = SMTPProbe(host, ip)
    if not is_allowed_target(ip):  # defence in depth: never connect to internal addresses
        p.error = "not tested: address is not publicly routable"
        return p
    _tls_session(p)
    if p.connected and RELAY_TEST:
        _relay_session(p)
    return p


def run(ctx: Context) -> list[CheckResult]:
    if not SMTP_TESTS:
        return [CheckResult("smtp-disabled", "SMTP server tests", INFO,
                            "Live SMTP tests are disabled on this server by the operator.")]
    mx, _ = get_mx(ctx)
    if not mx or is_null_mx(mx):
        return [CheckResult("smtp-skip", "SMTP server tests", INFO,
                            "Skipped – the domain has no usable MX records.", references=refs("rfc5321-mx"))]

    targets = []
    for _, host in mx[:MAX_HOSTS]:
        v4, _ = ctx.client.addresses(host)
        v4 = [ip for ip in v4 if is_allowed_target(ip)]
        if v4:
            targets.append((host, v4[0]))
    if not targets:
        return [CheckResult("smtp-skip", "SMTP server tests", INFO,
                            "Skipped – no MX host has a public IPv4 address to test.")]

    with ThreadPoolExecutor(max_workers=MAX_HOSTS) as pool:
        probes = list(pool.map(lambda t: probe(*t), targets))
    out: list[CheckResult] = []

    conn = [p for p in probes if p.connected]
    failed = [f"{p.host} ({p.ip}): {p.error}" for p in probes if not p.connected]
    if not conn:
        out.append(CheckResult(
            "smtp-connect", "SMTP connection (port 25)", INFO,
            "Could not connect to any mail server on port 25. Outbound port 25 may be blocked on the network "
            "running this checker, or the servers are down.", failed,
            "Verify from another network (e.g. 'telnet <mx-host> 25'). If the servers are really unreachable, "
            "check firewalls and that the MTA is listening on port 25.",
            refs("rfc5321"),
        ))
        return out
    out.append(CheckResult(
        "smtp-connect", "SMTP connection (port 25)", WARN if failed else PASS,
        f"Connected to {len(conn)} of {len(probes)} tested mail servers." ,
        [f"{p.host} ({p.ip}): connected" for p in conn] + failed,
        "Make sure every MX host accepts connections on port 25 (or remove it from the MX set). "
        "Note: the failures might be caused by port 25 filtering on the checker's network." if failed else None,
        refs("rfc5321"),
    ))

    bad_banner = [f"{p.host}: {p.banner_code} {p.banner}" for p in conn if p.banner_code != 220]
    out.append(CheckResult(
        "smtp-banner", "SMTP greeting", WARN if bad_banner else PASS,
        "Some servers did not greet with a 220 response." if bad_banner else "All servers send a 220 greeting.",
        bad_banner or [f"{p.host}: {p.banner_code} {p.banner}" for p in conn],
        "The server should greet clients with '220 <hostname> ESMTP …'." if bad_banner else None,
        refs("rfc5321-greeting"),
    ))

    no_host = [f"{p.host}: '{p.banner}'" for p in conn if p.banner_code == 220 and
               not (p.banner.split() and "." in p.banner.split()[0])]
    if no_host:
        out.append(CheckResult(
            "smtp-banner-host", "Greeting contains host name", WARN,
            "The 220 greeting should begin with the server's fully-qualified host name.", no_host,
            "Configure the MTA's host name / banner (e.g. Postfix 'smtpd_banner = $myhostname ESMTP').",
            refs("rfc5321-greeting"),
        ))

    no_tls = [p.host for p in conn if not p.starttls]
    out.append(CheckResult(
        "smtp-starttls", "STARTTLS support", FAIL if no_tls else PASS,
        "Some mail servers do not offer STARTTLS – mail to them travels unencrypted." if no_tls
        else "All tested mail servers offer STARTTLS.",
        no_tls, "Enable STARTTLS on the MTA with a valid certificate." if no_tls else None,
        refs("rfc3207", "rfc8461"),
    ))

    tls = [p for p in conn if p.starttls]
    if tls:
        bad = [f"{p.host}: {p.tls_error}" for p in tls if not p.tls_ok]
        now = dt.datetime.now(dt.timezone.utc)
        soon = [f"{p.host}: expires {p.cert_expires:%Y-%m-%d}" for p in tls
                if p.tls_ok and p.cert_expires and (p.cert_expires - now).days < 14]
        good = [f"{p.host}: {p.tls_version}, certificate valid until "
                f"{p.cert_expires:%Y-%m-%d}" if p.cert_expires else f"{p.host}: {p.tls_version}" for p in tls if p.tls_ok]
        status = WARN if bad or soon else PASS
        out.append(CheckResult(
            "smtp-tls-cert", "TLS certificate", status,
            "Some mail servers present an invalid TLS certificate or one that expires soon." if status == WARN
            else "TLS certificates are valid for the MX host names.",
            bad + soon + good,
            "Install a certificate from a public CA that covers the MX host name and renew it before expiry. "
            "Valid certificates are required for MTA-STS enforcement." if status == WARN else None,
            refs("rfc3207", "rfc8461"),
        ))

    tested = [p for p in conn if p.relay_code is not None]
    open_relay = [f"{p.host}: RCPT TO:<{RELAY_TO}> → {p.relay_code} {p.relay_msg}" for p in tested if p.relay_code in (250, 251)]
    if open_relay:
        out.append(CheckResult(
            "smtp-relay", "Open relay", FAIL,
            "A mail server accepted a recipient in a foreign domain from an unauthenticated client – it may be an open relay.",
            open_relay,
            "Restrict relaying to authenticated users / trusted networks (e.g. Postfix 'smtpd_relay_restrictions = "
            "permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination').",
            refs("rfc2505", "rfc5321"),
        ))
    elif not RELAY_TEST:
        out.append(CheckResult("smtp-relay", "Open relay", INFO,
                               "The open-relay test is disabled on this server by the operator."))
    elif tested:
        out.append(CheckResult(
            "smtp-relay", "Open relay", PASS,
            "Mail servers refused to relay to a foreign domain.",
            [f"{p.host}: {p.relay_code} {p.relay_msg[:120]}" for p in tested], references=refs("rfc2505"),
        ))
    return out
