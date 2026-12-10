import pytest

from app.validation import InvalidDomain, normalize_domain


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("  Example.COM.  ", "example.com"),
    ("https://www.Example.com/path?q=1", "www.example.com"),
    ("user@example.org", "example.org"),
    ("example.com:8080", "example.com"),
    ("bücher.de", "xn--bcher-kva.de"),
    ("_dmarc.example.com", "_dmarc.example.com"),
])
def test_normalize_ok(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "1.2.3.4", "2001:db8::1", "[2001:db8::1]", "localhost",
                                 "-bad.com", "exa mple.com", "a" * 64 + ".com", "example.123"])
def test_normalize_rejects(raw):
    with pytest.raises(InvalidDomain):
        normalize_domain(raw)
