import csv
import json

from hunter import cli
from hunter.report import write_csv, write_html, write_json
from hunter.scan import Result


def sample():
    return [
        Result(domain="paytm-kyc.com", display="paytm-kyc.com", fuzzer="keyword", registered=True, ips=["203.0.113.7"],
               http_status=200, title='<script>alert("x")</script> KYC', has_login_form=True, score=95, level="high",
               reasons=["Page asks for passwords / OTP / card details"]),
        Result(domain="xn--pytm-53d.com", display="pаytm.com", fuzzer="idn-homoglyph", registered=False, level="available"),
    ]


def test_html_report_escapes_untrusted_titles(tmp_path):
    out = tmp_path / "r.html"
    write_html(str(out), "paytm.com", sample(), {"checks": ["dns", "http"]})
    html = out.read_text(encoding="utf-8")
    assert "paytm-kyc.com" in html and "pаytm.com" in html and "xn--pytm-53d.com" in html
    assert '<script>alert("x")</script>' not in html  # attacker-controlled page title must be escaped
    assert "&lt;script&gt;" in html


def test_json_and_csv(tmp_path):
    write_json(str(tmp_path / "r.json"), "paytm.com", sample(), {"checks": ["dns"]})
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert data["original"] == "paytm.com" and len(data["results"]) == 2

    write_csv(str(tmp_path / "r.csv"), sample())
    rows = list(csv.DictReader((tmp_path / "r.csv").open(encoding="utf-8")))
    assert rows[0]["domain"] == "paytm-kyc.com" and rows[0]["ips"] == "203.0.113.7"


def test_cli_generate_only(capsys):
    assert cli.main(["paytm.com", "--fuzzers", "transposition", "-q"]) == 0
    out = capsys.readouterr().out
    assert "pyatm.com" in out


def test_cli_bad_domain(capsys):
    assert cli.main(["localhost"]) == 2


def test_cli_check_writes_reports(tmp_path, monkeypatch, capsys):
    from hunter import checks

    # Fake DNS: only one lookalike exists. No network needed.
    live = {"pyatm.com", "example.com"}
    monkeypatch.setattr(checks, "resolve", lambda d: checks.DnsResult(ips=["192.0.2.1"]) if d in live else checks.DnsResult(error="NXDOMAIN"))

    prefix = tmp_path / "out" / "paytm"
    assert cli.main(["paytm.com", "--fuzzers", "transposition", "--check", "-q", "-o", str(prefix)]) == 0
    data = json.loads((tmp_path / "out" / "paytm.json").read_text(encoding="utf-8"))
    reg = [r["domain"] for r in data["results"] if r["registered"]]
    assert reg == ["pyatm.com"]
    assert (tmp_path / "out" / "paytm.html").exists() and (tmp_path / "out" / "paytm.csv").exists()

    # Second run against the first as baseline: nothing new.
    assert cli.main(["paytm.com", "--fuzzers", "transposition", "--check", "-q", "-o", str(prefix) + "2",
                     "--baseline", str(prefix) + ".json"]) == 0
    data2 = json.loads((tmp_path / "out" / "paytm2.json").read_text(encoding="utf-8"))
    assert not any(r["new_since_baseline"] for r in data2["results"])


def test_cli_refuses_when_dns_is_down(monkeypatch, capsys):
    from hunter import checks

    monkeypatch.setattr(checks, "resolve", lambda d: checks.DnsResult(error="NXDOMAIN"))
    assert cli.main(["paytm.com", "--fuzzers", "transposition", "--check"]) == 3
    assert "DNS isn't working" in capsys.readouterr().err


def test_dns_failure_is_unknown_not_available():
    from hunter import checks
    from hunter.permutations import Candidate
    from hunter.scan import Scanner

    r = Scanner("paytm.com", resolver=lambda d: checks.DnsResult(error="Temporary failure in name resolution")).check_one(
        Candidate("pyatm.com", "transposition"))
    assert r.level == "unknown" and not r.registered
