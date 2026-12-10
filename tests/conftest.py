import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest

from app.context import Context, NSInfo
from app.resolver import Delegation, DNSClient, Lookup, QueryResult


class FakeClient(DNSClient):
    """DNSClient backed by an in-memory zone: {(name, type): [rdata text, ...]}."""

    def __init__(self, records=None):
        super().__init__()
        self.records = {}
        for (name, rdtype), values in (records or {}).items():
            self.add(name, rdtype, *values)

    def add(self, name, rdtype, *values):
        rdt = dns.rdatatype.from_text(rdtype)
        self.records[(name.lower().rstrip("."), rdtype)] = [
            dns.rdata.from_text(dns.rdataclass.IN, rdt, v) for v in values
        ]

    def _lookup(self, name, rdtype):
        recs = self.records.get((str(name).lower().rstrip("."), rdtype))
        return Lookup(list(recs), "NOERROR") if recs else Lookup([], "NXDOMAIN")

    def query(self, *a, **kw):
        return QueryResult(None, "offline")


@pytest.fixture
def make_ctx():
    def _make(records=None, ns=None, domain="example.com", parent_ns=None):
        client = FakeClient(records)
        names = parent_ns if parent_ns is not None else [n.name for n in (ns or [])]
        ctx = Context(domain, client, Delegation(domain, parent_zone="com", ns_names=names))
        ctx.ns = {n.name: n for n in (ns or [])}
        ctx.child_ns_names = sorted({x for n in (ns or []) for x in n.ns_set}) or names
        return ctx
    return _make


def good_ns(name, ip, nsset, soa=None):
    rd = soa or dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SOA,
                                     "ns1.example.com. hostmaster.example.com. 2026121001 7200 3600 1209600 3600")
    return NSInfo(name, ipv4=[ip], ipv6=["2001:db8::1"], queried_ip=ip, responded=True, rcode="NOERROR",
                  authoritative=True, soa=rd, ns_set=nsset, open_recursion=False, tcp_ok=True, rtt_ms=5)
