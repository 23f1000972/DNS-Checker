from app.checks.mail_auth import check_dmarc, check_spf


def by_id(results):
    return {r.id: r for r in results}


def test_spf_missing(make_ctx):
    r = by_id(check_spf(make_ctx({}), null_mx=False))
    assert r["spf-present"].status == "fail"


def test_spf_multiple(make_ctx):
    ctx = make_ctx({("example.com", "TXT"): ['"v=spf1 -all"', '"v=spf1 mx -all"']})
    assert by_id(check_spf(ctx, False))["spf-present"].status == "fail"


def test_spf_plus_all_and_ptr(make_ctx):
    ctx = make_ctx({("example.com", "TXT"): ['"v=spf1 ptr +all"']})
    r = by_id(check_spf(ctx, False))
    assert r["spf-all"].status == "fail"
    assert r["spf-ptr"].status == "warn"


def test_spf_good(make_ctx):
    ctx = make_ctx({("example.com", "TXT"): ['"v=spf1 ip4:192.0.2.0/24 include:_spf.mail.test -all"'],
                    ("_spf.mail.test", "TXT"): ['"v=spf1 ip4:198.51.100.1 ~all"']})
    r = by_id(check_spf(ctx, False))
    assert r["spf-syntax"].status == "pass"
    assert r["spf-all"].status == "pass"
    assert r["spf-lookups"].status == "pass"


def test_spf_syntax_error(make_ctx):
    ctx = make_ctx({("example.com", "TXT"): ['"v=spf1 ip4:999.1.1.1 foo -all"']})
    r = by_id(check_spf(ctx, False))
    assert r["spf-syntax"].status == "fail"
    assert len(r["spf-syntax"].details) == 2


def test_spf_too_many_lookups(make_ctx):
    recs = {("example.com", "TXT"): ['"v=spf1 ' + " ".join(f"include:i{i}.test" for i in range(11)) + ' -all"']}
    for i in range(11):
        recs[(f"i{i}.test", "TXT")] = ['"v=spf1 -all"']
    r = by_id(check_spf(make_ctx(recs), False))
    assert r["spf-lookups"].status == "fail"


def test_spf_broken_include(make_ctx):
    ctx = make_ctx({("example.com", "TXT"): ['"v=spf1 include:missing.test -all"']})
    assert by_id(check_spf(ctx, False))["spf-lookups"].status == "fail"


def test_dmarc_missing(make_ctx):
    assert by_id(check_dmarc(make_ctx({})))["dmarc-present"].status == "fail"


def test_dmarc_none_policy_no_rua(make_ctx):
    ctx = make_ctx({("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=none"']})
    r = by_id(check_dmarc(ctx))
    assert r["dmarc-policy"].status == "warn"
    assert r["dmarc-rua"].status == "warn"


def test_dmarc_external_rua_authorisation(make_ctx):
    ctx = make_ctx({("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:x@reports.test"']})
    assert by_id(check_dmarc(ctx))["dmarc-rua"].status == "warn"
    ctx.client.add("example.com._report._dmarc.reports.test", "TXT", '"v=DMARC1"')
    ctx.client._cache.clear()
    r = by_id(check_dmarc(ctx))
    assert r["dmarc-rua"].status == "pass"
    assert r["dmarc-policy"].status == "pass"
