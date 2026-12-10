"""Regression tests for the protections described in SECURITY.md. All offline."""
import asyncio

import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest
from fastapi.testclient import TestClient

import app.main as main
from app import limits
from app.checks import mail_auth, security, smtp
from app.context import _probe_nameserver
from app.netguard import REFUSED, is_allowed_target
from app.resolver import DNSClient
from tests.conftest import FakeClient, good_ns


# ------------------------------------------------------------------ egress guard
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1",
                                "224.0.0.1", "not-an-ip"])
def test_non_public_targets_rejected(ip):
    assert not is_allowed_target(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_targets_allowed(ip):
    assert is_allowed_target(ip)


def test_dns_query_never_sends_to_private_ip(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("packet sent to a forbidden address")
    monkeypatch.setattr(dns.query, "udp", boom)
    monkeypatch.setattr(dns.query, "tcp", boom)
    c = DNSClient()
    for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254"):
        r = c.query("example.com", "SOA", ip, tcp=True)
        assert r.response is None and r.error == REFUSED


def test_nameserver_with_private_ip_is_not_probed():
    client = FakeClient({("ns1.evil.test", "A"): ["10.0.0.53"]})
    calls = []
    client.query = lambda *a, **kw: calls.append(a)  # would record any direct query
    info = _probe_nameserver(client, "evil.test", "ns1.evil.test", {})
    assert calls == [] and info.queried_ip is None and not info.responded
    assert "not publicly routable" in info.error


def test_smtp_probe_refuses_private_ip(monkeypatch):
    monkeypatch.setattr(smtp, "_tls_session", lambda p: (_ for _ in ()).throw(AssertionError("connected")))
    p = smtp.probe("mx.evil.test", "127.0.0.1")
    assert not p.connected and "not publicly routable" in p.error


# ------------------------------------------------------------------ MTA-STS fetch
def test_mta_sts_private_address_not_fetched(monkeypatch):
    monkeypatch.setattr(mail_auth, "_PinnedHTTPSConnection",
                        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("connected")))
    client = FakeClient({("mta-sts.evil.test", "A"): ["169.254.169.254"]})
    policy, err = mail_auth.fetch_mta_sts_policy(client, "evil.test")
    assert policy is None and "non-public" in err


class _FakeResp:
    def __init__(self, status, body=b"", ctype="text/plain"):
        self.status, self._body, self._ctype = status, body, ctype

    def getheader(self, name, default=None):
        return {"content-type": self._ctype, "location": "http://169.254.169.254/latest/meta-data/"}.get(name.lower(), default)

    def read(self, n):
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk


def _fake_conn(resp):
    class Conn:
        def __init__(self, *a, **kw):
            pass

        def request(self, *a, **kw):
            pass

        def getresponse(self):
            return resp

        def close(self):
            pass
    return Conn


def test_mta_sts_redirect_not_followed(monkeypatch):
    monkeypatch.setattr(mail_auth, "_PinnedHTTPSConnection", _fake_conn(_FakeResp(302)))
    client = FakeClient({("mta-sts.evil.test", "A"): ["192.0.2.10"]})
    monkeypatch.setattr(mail_auth, "is_allowed_target", lambda ip: True)  # 192.0.2.0/24 is TEST-NET
    policy, err = mail_auth.fetch_mta_sts_policy(client, "evil.test")
    assert policy is None and "redirect" in err


def test_mta_sts_body_is_capped(monkeypatch):
    big = b"version: STSv1\n" + b"x" * (limits.HTTP_MAX_BYTES * 4)
    monkeypatch.setattr(mail_auth, "_PinnedHTTPSConnection", _fake_conn(_FakeResp(200, big)))
    monkeypatch.setattr(mail_auth, "is_allowed_target", lambda ip: True)
    client = FakeClient({("mta-sts.evil.test", "A"): ["192.0.2.10"]})
    policy, err = mail_auth.fetch_mta_sts_policy(client, "evil.test")
    assert err is None and len(policy) <= limits.HTTP_MAX_BYTES


def test_mta_sts_only_known_fields_reported(monkeypatch, make_ctx):
    body = b"version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\nAccessKeyId: SECRET123\n"
    monkeypatch.setattr(mail_auth, "_PinnedHTTPSConnection", _fake_conn(_FakeResp(200, body)))
    monkeypatch.setattr(mail_auth, "is_allowed_target", lambda ip: True)
    ctx = make_ctx({("_mta-sts.example.com", "TXT"): ['"v=STSv1; id=1"'],
                    ("mta-sts.example.com", "A"): ["192.0.2.10"]})
    res = {r.id: r for r in mail_auth.check_mta_sts(ctx, ["mx.example.com"])}
    assert res["mta-sts"].status == "pass"
    assert not any("SECRET" in d for d in res["mta-sts"].details)


# ------------------------------------------------------------------ work caps
def txt(value: str) -> str:
    """TXT rdata text with the value split into <=255-byte character-strings."""
    return " ".join(f'"{value[i:i + 255]}"' for i in range(0, len(value), 255))


def test_spf_include_bomb_is_bounded(make_ctx):
    recs = {}

    def add(name, depth):
        kids = [f"i{i}.{name}" for i in range(10)] if depth < 4 else []
        recs[(name, "TXT")] = [txt("v=spf1 " + " ".join(f"include:{k}" for k in kids) + " -all")]
        for k in kids:
            add(k, depth + 1)

    add("example.com", 0)  # ~11k records if fully followed
    ctx = make_ctx(recs)
    calls = []
    orig = ctx.client._lookup
    ctx.client._lookup = lambda n, t: (calls.append(n), orig(n, t))[1]
    res = {r.id: r for r in mail_auth.check_spf(ctx, False)}
    assert res["spf-lookups"].status == "fail"
    assert len(calls) <= limits.MAX_SPF_RECORDS + 2


def test_dmarc_rua_destinations_capped(make_ctx):
    rua = ",".join(f"mailto:r@d{i}.test" for i in range(50))
    ctx = make_ctx({("_dmarc.example.com", "TXT"): [txt(f"v=DMARC1; p=reject; rua={rua}")]})
    calls = []
    orig = ctx.client._lookup
    ctx.client._lookup = lambda n, t: (calls.append(n), orig(n, t))[1]
    mail_auth.check_dmarc(ctx)
    assert sum("_report._dmarc" in n for n in calls) <= limits.MAX_DMARC_RUA


def test_dnssec_keytrap_guard(monkeypatch, make_ctx):
    import dns.dnssec
    monkeypatch.setattr(dns.dnssec, "validate", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("validated")))
    key = "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
    keys = [key] * (limits.MAX_DNSSEC_RRS + 1)

    class Resp:
        answer = []
    rrset = [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, k) for k in keys]
    monkeypatch.setattr(security, "_rrsets", lambda resp, rdtype, name: (rrset, None))
    s = good_ns("ns1.example.net", "8.8.8.8", ["ns1.example.net"])
    ctx = make_ctx({("example.com", "DS"): ["2371 13 2 " + "A" * 64]}, ns=[s])
    ctx.client.query = lambda *a, **kw: type("R", (), {"response": Resp(), "error": None})()
    res = security.check_dnssec(ctx)
    assert res[0].id == "dnssec-limits" and res[0].status == "warn"


# ------------------------------------------------------------------ HTTP layer
client = TestClient(main.app)


def test_security_headers_present():
    for path in ("/", "/api/check?domain=1.2.3.4"):
        h = client.get(path).headers
        assert "script-src 'self'" in h["content-security-policy"]
        assert "'unsafe-inline'" not in h["content-security-policy"]
        assert h["x-content-type-options"] == "nosniff"
        assert h["x-frame-options"] == "DENY"
        assert h["referrer-policy"] == "no-referrer"
    assert client.get("/api/check?domain=1.2.3.4").headers["cache-control"] == "no-store"


def test_no_inline_scripts_in_page():
    html = client.get("/").text
    assert "<script>" not in html


def test_docs_disabled_by_default():
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_report_page_escapes_domain():
    r = client.get('/report/"><script>alert(1)</script>')
    assert "<script>alert(1)" not in r.text


def test_cache_and_rate_state_bounded(monkeypatch):
    monkeypatch.setattr(limits, "CACHE_MAX", 5)
    monkeypatch.setattr(limits, "MAX_CLIENTS_TRACKED", 5)
    monkeypatch.setattr(limits, "GLOBAL_RATE", 10_000)
    main._cache.clear(), main._hits.clear(), main._global_hits.clear()
    for i in range(20):
        main._cache_put({f"d{i}.test"}, 0.0 + i, {"domain": f"d{i}.test"})
        main._rate_limited(f"198.51.100.{i}")
    assert len(main._cache) <= 5 and len(main._hits) <= 5


def test_ipv6_clients_bucketed_by_64():
    assert main.client_key("2001:db8:1:2::1") == main.client_key("2001:db8:1:2:ffff::9")
    assert main.client_key("2001:db8:1:3::1") != main.client_key("2001:db8:1:2::1")
    assert main.client_key("203.0.113.7") == "203.0.113.7"
    assert main.client_key("::ffff:203.0.113.7") == "203.0.113.7"
    assert main.client_key(None) == "unknown"


def test_global_rate_limit(monkeypatch):
    monkeypatch.setattr(limits, "GLOBAL_RATE", 3)
    main._hits.clear(), main._global_hits.clear()
    results = [main._rate_limited(f"203.0.113.{i}") for i in range(5)]
    assert results[:3] == [None] * 3 and all(results[3:])


def test_busy_server_returns_503(monkeypatch):
    monkeypatch.setattr(limits, "QUEUE_WAIT", 0.05)
    monkeypatch.setattr(main, "run_checks", lambda d: {"domain": d})
    main._cache.clear(), main._hits.clear(), main._global_hits.clear()
    sem = asyncio.Semaphore(0)  # no free slots
    monkeypatch.setattr(main, "_get_slots", lambda: sem)
    r = client.get("/api/check", params={"domain": "busy.example.com"})
    assert r.status_code == 503 and r.headers["retry-after"]


def test_internal_errors_are_generic():
    from app.checks import _safe

    def broken(ctx):
        raise RuntimeError("/etc/secret/path leaked")
    res = _safe(broken, None)
    assert "leaked" not in res[0].summary and "/etc" not in res[0].summary
