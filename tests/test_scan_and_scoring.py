import json
import socket
from datetime import datetime, timedelta, timezone

from hunter import checks
from hunter.checks import DnsResult, HttpResult, parse_rdap_registration
from hunter.permutations import Candidate
from hunter.scan import ScanOptions, Scanner, mark_new
from hunter.scoring import assess

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_unregistered_is_available():
    a = assess(fuzzer="omission", registered=False)
    assert (a.score, a.level) == (0, "available")


def test_phishing_page_scores_high():
    a = assess(
        fuzzer="keyword", registered=True, has_mx=True, http_status=200, has_login_form=True,
        mentions_brand=True, registered_on=NOW - timedelta(days=5), original_domain="paytm.com", now=NOW,
    )
    assert a.level == "high"
    assert a.score == 100
    assert any("5 days ago" in r for r in a.reasons)


def test_redirect_to_brand_is_brand_owned():
    a = assess(fuzzer="tld-swap", registered=True, http_status=200, final_url="https://www.paytm.com/",
               original_domain="paytm.com")
    assert a.level == "brand-owned"


def test_dns_only_scan_is_labelled_registered():
    a = assess(fuzzer="omission", registered=True, web_checked=False)
    assert a.level == "registered"


def test_registered_without_website_is_parked():
    a = assess(fuzzer="omission", registered=True, web_checked=True)
    assert a.level == "parked"


def test_rdap_parsing():
    data = {"events": [{"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
                       {"eventAction": "registration", "eventDate": "2025-11-20T10:00:00Z"}]}
    assert parse_rdap_registration(data) == datetime(2025, 11, 20, 10, tzinfo=timezone.utc)
    assert parse_rdap_registration({}) is None


def fake_world():
    """A tiny offline internet for tests."""
    dns = {
        "paytm-kyc.com": DnsResult(ips=["203.0.113.7"], mx=["mx.paytm-kyc.com"]),
        "paytm.in": DnsResult(ips=["198.51.100.2"]),
        "patm.com": DnsResult(ips=["192.0.2.10"]),
    }
    web = {
        "paytm-kyc.com": HttpResult(200, "https://paytm-kyc.com/", "Paytm KYC Update", True, True, False),
        "paytm.in": HttpResult(200, "https://paytm.com/", "Paytm", False, True, True),
    }
    rdap = {"paytm-kyc.com": NOW - timedelta(days=3)}
    return (
        lambda d: dns.get(d, DnsResult(error="NXDOMAIN")),
        lambda d, brand, timeout: web.get(d, HttpResult(error="connection refused")),
        lambda d: rdap.get(d),
    )


def test_scanner_end_to_end_offline(tmp_path):
    resolver, fetcher, rdap = fake_world()
    cands = [Candidate("paytm-kyc.com", "keyword"), Candidate("paytm.in", "tld-swap"),
             Candidate("patm.com", "omission"), Candidate("paytmm.com", "repetition")]
    scanner = Scanner("paytm.com", ScanOptions(http=True, rdap=True, workers=4), resolver, fetcher, rdap, now=NOW)
    results = scanner.run(cands)
    by = {r.domain: r for r in results}

    assert results[0].domain == "paytm-kyc.com"  # sorted by risk
    assert by["paytm-kyc.com"].level == "high"
    assert by["paytm-kyc.com"].registered_on == (NOW - timedelta(days=3)).date().isoformat()
    assert by["paytm.in"].level == "brand-owned"
    assert by["patm.com"].level == "parked"
    assert by["paytmm.com"].level == "available"


def test_mark_new_against_baseline():
    resolver, fetcher, rdap = fake_world()
    scanner = Scanner("paytm.com", ScanOptions(), resolver, fetcher, rdap, now=NOW)
    results = scanner.run([Candidate("paytm-kyc.com", "keyword"), Candidate("patm.com", "omission")])
    baseline = [{"domain": "patm.com", "registered": True}, {"domain": "paytm-kyc.com", "registered": False}]
    assert mark_new(results, baseline) == 1
    assert {r.domain for r in results if r.new_since_baseline} == {"paytm-kyc.com"}


def test_resolve_handles_nxdomain(monkeypatch):
    def boom(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(checks.socket, "getaddrinfo", boom)
    monkeypatch.setattr(checks, "_dns_resolver", None)
    r = checks.resolve("definitely-not-real.example")
    assert not r.registered and r.error == "NXDOMAIN"


def test_resolve_collects_ips(monkeypatch):
    infos = [(2, 1, 6, "", ("203.0.113.5", 0)), (2, 1, 6, "", ("203.0.113.5", 0)), (10, 1, 6, "", ("2001:db8::1", 0, 0, 0))]
    monkeypatch.setattr(checks.socket, "getaddrinfo", lambda *a, **k: infos)
    monkeypatch.setattr(checks, "_dns_resolver", None)
    r = checks.resolve("x.example")
    assert r.ips == ["2001:db8::1", "203.0.113.5"] and r.registered
