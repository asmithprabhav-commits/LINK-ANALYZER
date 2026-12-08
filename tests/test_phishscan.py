"""Unit and API tests. Network checks are mocked so the suite is fast, offline and deterministic."""

import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from phishscan import analyze, online
from phishscan.__main__ import main as cli
from phishscan.api import app
from phishscan.lexical import parse
from phishscan.report import to_html, to_markdown


def ids(url, **kw):
    return {f.id for f in analyze(url, **kw).findings}


# ---------------------------------------------------------------- parsing
def test_parse_adds_scheme_and_extracts_registrable_domain():
    p = parse("login.paypal.co.uk/path")
    assert (p.scheme, p.host, p.registrable, p.subdomain) == ("http", "login.paypal.co.uk", "paypal.co.uk", "login")


@pytest.mark.parametrize("bad", ["", "   ", "http://", "https://exa mple.com:99999"])
def test_parse_rejects_invalid(bad):
    with pytest.raises(ValueError):
        parse(bad)


# ---------------------------------------------------------------- regressions from v1
def test_uppercase_https_is_secure():          # v1 flagged HTTPS:// as "no HTTPS"
    assert "no_https" not in ids("HTTPS://example.com")


def test_version_number_in_path_is_not_an_ip():  # v1 matched any a.b.c.d anywhere in the URL
    assert "ip_host" not in ids("https://example.com/v1.2.3.4/download")


def test_at_in_query_is_not_userinfo():        # v1 flagged any '@'
    assert "userinfo_at" not in ids("https://example.com/contact?email=a@b.com")


# ---------------------------------------------------------------- lexical rules
@pytest.mark.parametrize("url,expected", [
    ("http://203.0.113.5/login", "ip_host"),
    ("http://3232235777/", "ip_host"),                       # decimal-encoded IPv4
    ("https://www.google.com@evil.example/", "userinfo_at"),
    ("http://example.com", "no_https"),
    ("https://xn--pple-43d.com", "idn_host"),
    ("https://example.com:8443/", "nonstandard_port"),
    ("https://bit.ly/abc", "shortener"),
    ("https://free-gift.xyz", "abused_tld"),
    ("https://a.b.c.example.com", "deep_subdomain"),
    ("https://paypal-login.com", "brand_impersonation"),
    ("https://secure.paypalsecure.com", "brand_impersonation"),
    ("https://sbi.co.in.kyc-update.top/", "brand_impersonation"),
    ("https://paypa1.com", "typosquat"),
    ("https://micros0ft.com", "typosquat"),
    ("https://example.com/verify-account", "sensitive_words"),
    ("https://example.com/r?url=https://evil.example", "embedded_redirect"),
    ("javascript:alert(1)", "dangerous_scheme"),
    ("https://kucoin-withdrawal-blocked.pages.dev/", "brand_impersonation"),
    ("https://binance-red-packet.vercel.app", "free_hosting"),
    ("https://icloud.example-support.com/", "brand_impersonation"),   # alias -> apple
    ("https://www.roblox.com.ss/users/1", "brand_impersonation"),     # com.ss is a real public suffix
    ("https://www.roblox.com.login-check.ru/", "domain_in_subdomain"),
    ("https://sites.google.com/view/verify-now", "free_hosting"),
])
def test_rule_fires(url, expected):
    assert expected in ids(url)


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://accounts.google.com/",
                                 "https://applebees.com", "https://www.icicibank.com", "https://github.com/",
                                 "https://googleusercontent.com/x"])
def test_official_and_lookalike_free_domains_not_flagged_as_impersonation(url):
    assert not ids(url) & {"brand_impersonation", "typosquat"}


def test_free_hosting_alone_stays_low():
    # developers use these platforms legitimately; hosting alone must not mark a site as suspicious
    assert analyze("https://asmithprabhav-commits.github.io/my-portfolio/").level == "low"


def test_punycode_hyphens_not_counted():
    assert "hyphenated_domain" not in ids("https://xn--pple-43d.com")


def test_score_levels_and_cap():
    assert analyze("https://www.wikipedia.org/").level == "low"
    assert analyze("http://paypal-login-verify.com/account").level == "high"
    # 30 ip + 25 userinfo + 10 http + 10 port + 15 words (capped) + 10 redirect + 5 long = 105 -> capped at 100
    r = analyze("http://user@203.0.113.9:8080/login/verify/account/password//x?url=http://example.org/a")
    assert r.score == 100 and r.level == "high"
    assert [f.points for f in r.findings] == sorted((f.points for f in r.findings), reverse=True)


# ---------------------------------------------------------------- online checks (mocked)
@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr(online.socket, "getaddrinfo",
                        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", port))])


def test_online_checks_blocked_for_private_addresses(monkeypatch):
    monkeypatch.setattr(online.socket, "getaddrinfo", lambda host, port, type=0: [(2, 1, 6, "", ("10.0.0.5", port))])
    called = []
    monkeypatch.setattr(online, "inspect_certificate", lambda *a, **k: called.append(1))
    r = analyze("https://intranet.example.com", online_checks=True)
    assert r.checks == ["lexical"] and not called
    assert "non-public address" in r.notes[0]


def test_online_invalid_cert_young_domain_and_blocklist(public_dns, monkeypatch):
    monkeypatch.setattr(online, "inspect_certificate", lambda host, port=443: {"valid": False,
                                                                               "error": "certificate has expired"})
    monkeypatch.setattr(online, "domain_age", lambda d: {"available": True, "registered": "2026-12-01", "age_days": 7})
    monkeypatch.setattr(online, "safe_browsing", lambda u: {"configured": True, "listed": True,
                                                            "threats": ["SOCIAL_ENGINEERING"]})
    r = analyze("https://example.com", online_checks=True)
    assert {"ssl_invalid", "young_domain", "blocklisted"} <= {f.id for f in r.findings}
    assert r.score == 100 and set(r.checks) == {"lexical", "dns", "ssl", "rdap", "safe_browsing"}


def test_online_clean_site_and_missing_reputation_key(public_dns, monkeypatch):
    monkeypatch.setattr(online, "inspect_certificate", lambda host, port=443: {
        "valid": True, "issuer": "Example CA", "not_before": "2020-01-01", "not_after": "2030-01-01",
        "age_days": 2000, "days_left": 1000, "tls_version": "TLSv1.3"})
    monkeypatch.setattr(online, "domain_age", lambda d: {"available": True, "registered": "1995-08-14", "age_days": 11000})
    monkeypatch.delenv("GOOGLE_SAFE_BROWSING_KEY", raising=False)
    r = analyze("https://example.com", online_checks=True)
    assert r.score == 0 and r.level == "low"
    assert any("GOOGLE_SAFE_BROWSING_KEY" in n for n in r.notes)


def test_dns_failure_is_a_finding(monkeypatch):
    def fail(*a, **k):
        raise online.socket.gaierror("nope")
    monkeypatch.setattr(online.socket, "getaddrinfo", fail)
    assert "dns_failure" in ids("https://does-not-exist.example", online_checks=True)


def test_rdap_parsing(monkeypatch):
    monkeypatch.setattr(online, "_get_json", lambda url, data=None: {"events": [
        {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "2026-11-28T10:00:00Z"}]})
    res = online.domain_age("example.com", now=datetime(2026, 12, 8, tzinfo=timezone.utc))
    assert res == {"available": True, "registered": "2026-11-28", "age_days": 9}


def test_safe_browsing_request_and_response(monkeypatch):
    seen = {}

    def fake(url, data=None):
        seen["url"], seen["data"] = url, data
        return {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
    monkeypatch.setattr(online, "_get_json", fake)
    res = online.safe_browsing("http://bad.example/", api_key="k123")
    assert res == {"configured": True, "listed": True, "threats": ["SOCIAL_ENGINEERING"]}
    assert seen["data"]["threatInfo"]["threatEntries"] == [{"url": "http://bad.example/"}]


# ---------------------------------------------------------------- reports, CLI, API
def test_reports_escape_untrusted_input():
    r = analyze("http://evil.example/<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in to_html(r)
    assert "# URL security report" in to_markdown(r)


def test_cli_exit_codes(capsys):
    assert cli(["https://www.wikipedia.org/"]) == 0
    assert cli(["http://paypal-login-verify.com/account", "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out.split("\n", 1)[1])["level"] == "high"
    assert cli([""]) == 2


client = TestClient(app)


def test_api_health():
    assert client.get("/health").json()["status"] == "ok"


def test_api_analyze_post_and_get():
    body = client.post("/api/v1/analyze", json={"url": "http://paypal-login-verify.com/account"}).json()
    assert body["level"] == "high" and body["findings"][0]["id"] == "brand_impersonation"
    assert client.get("/api/v1/analyze", params={"url": "https://example.com"}).json()["level"] == "low"


def test_api_validation():
    assert client.post("/api/v1/analyze", json={"url": ""}).status_code == 422
    assert client.post("/api/v1/analyze", json={"url": "a" * 3000}).status_code == 422
    assert client.get("/api/v1/analyze", params={"url": "http://"}).status_code == 422


def test_api_report_formats():
    r = client.get("/api/v1/report", params={"url": "http://paypal-login-verify.com/a"})
    assert r.headers["content-type"].startswith("text/html") and "URL security report" in r.text
    assert client.get("/api/v1/report", params={"url": "https://example.com", "format": "markdown"}).text.startswith("#")
