from fastapi.testclient import TestClient

import app.main as main

client = TestClient(main.app)


def test_index():
    r = client.get("/")
    assert r.status_code == 200 and "DNS" in r.text


def test_report_page_prefills_domain():
    r = client.get("/report/example.com")
    assert 'value="example.com"' in r.text


def test_invalid_domain_rejected():
    r = client.get("/api/check", params={"domain": "1.2.3.4"})
    assert r.status_code == 400


def test_check_uses_cache(monkeypatch):
    calls = []

    def fake(domain):
        calls.append(domain)
        return {"domain": domain, "summary": {}, "categories": [], "recommendations": [], "notes": []}

    monkeypatch.setattr(main, "run_checks", fake)
    main._cache.clear()
    a = client.get("/api/check", params={"domain": "HTTPS://Example.com/"}).json()
    b = client.get("/api/check", params={"domain": "example.com"}).json()
    assert a["domain"] == "example.com" and a["cached"] is False and b["cached"] is True
    assert calls == ["example.com"]
