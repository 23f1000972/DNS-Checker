import dns.rdata
import dns.rdataclass
import dns.rdatatype

from app.checks import mx, ns, parent, soa
from tests.conftest import good_ns


def by_id(results):
    return {r.id: r for r in results}


def test_single_nameserver_fails(make_ctx):
    ctx = make_ctx(ns=[good_ns("ns1.example.com", "192.0.2.1", ["ns1.example.com"])])
    assert by_id(ns.run(ctx))["ns-count"].status == "fail"


def test_healthy_nameservers(make_ctx):
    s = ["ns1.example.net", "ns2.example.org"]
    ctx = make_ctx(ns=[good_ns(s[0], "192.0.2.1", s), good_ns(s[1], "198.51.100.1", s)])
    r = by_id(ns.run(ctx))
    for key in ("ns-count", "ns-respond", "ns-auth", "ns-recursion", "ns-tcp", "ns-diversity", "ns-ipv6"):
        assert r[key].status == "pass", key


def test_lame_open_recursive_same_subnet(make_ctx):
    s = ["ns1.example.net", "ns2.example.net"]
    a, b = good_ns(s[0], "192.0.2.1", s), good_ns(s[1], "192.0.2.2", s)
    b.authoritative = False
    a.open_recursion = True
    r = by_id(ns.run(make_ctx(ns=[a, b])))
    assert r["ns-auth"].status == "fail"
    assert r["ns-recursion"].status == "fail"
    assert r["ns-diversity"].status == "warn"


def test_parent_child_mismatch(make_ctx):
    s = ["ns1.example.net", "ns2.example.net"]
    ctx = make_ctx(ns=[good_ns(s[0], "192.0.2.1", s), good_ns(s[1], "198.51.100.1", s)],
                   parent_ns=["ns1.example.net", "ns3.example.net"])
    assert by_id(parent.run(ctx))["parent-child-ns"].status == "warn"


def test_missing_glue(make_ctx):
    s = ["ns1.example.com", "ns2.example.com"]
    ctx = make_ctx(ns=[good_ns(s[0], "192.0.2.1", s), good_ns(s[1], "198.51.100.1", s)])
    assert by_id(parent.run(ctx))["parent-glue"].status == "fail"


def test_soa_serial_mismatch_and_bad_timers(make_ctx):
    s = ["ns1.example.net", "ns2.example.net"]
    other = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SOA,
                                "ns1.example.net. hostmaster.example.com. 2026121002 60 120 600 5")
    ctx = make_ctx(ns=[good_ns(s[0], "192.0.2.1", s), good_ns(s[1], "198.51.100.1", s, soa=other)])
    r = by_id(soa.run(ctx))
    assert r["soa-serial-sync"].status == "warn"
    assert r["soa-serial-format"].status == "pass"


def test_soa_good_timers(make_ctx):
    s = ["ns1.example.com", "ns2.example.net"]
    ctx = make_ctx(ns=[good_ns(s[0], "192.0.2.1", s), good_ns(s[1], "198.51.100.1", s)])
    r = by_id(soa.run(ctx))
    for key in ("soa-serial-sync", "soa-mname", "soa-rname", "soa-refresh", "soa-retry", "soa-expire", "soa-minimum"):
        assert r[key].status == "pass", key


def test_mx_cname_and_private(make_ctx):
    ctx = make_ctx({
        ("example.com", "MX"): ["10 mail.example.com.", "20 backup.example.com."],
        ("mail.example.com", "CNAME"): ["real.example.net."],
        ("mail.example.com", "A"): ["192.0.2.25"],
        ("backup.example.com", "A"): ["10.0.0.5"],
    })
    r = by_id(mx.run(ctx))
    assert r["mx-cname"].status == "fail"
    assert r["mx-public"].status == "fail"
    assert r["mx-resolve"].status == "pass"


def test_null_mx(make_ctx):
    ctx = make_ctx({("example.com", "MX"): ["0 ."]})
    r = mx.run(ctx)
    assert len(r) == 1 and r[0].status == "pass" and "null MX" in r[0].summary


def test_no_mx_warns(make_ctx):
    assert mx.run(make_ctx({}))[0].status == "warn"
