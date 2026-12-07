import pytest

from hunter.permutations import ALL_FUZZERS, generate, is_valid_domain, parse_domain


@pytest.mark.parametrize(
    "value,expected",
    [
        ("paytm.com", ("paytm", "com")),
        ("https://www.paytm.com/offers?x=1", ("paytm", "com")),
        ("WWW.SBI.CO.IN", ("sbi", "co.in")),
        ("http://login.hdfcbank.com", ("hdfcbank", "com")),
        ("irctc.co.in.", ("irctc", "co.in")),
    ],
)
def test_parse_domain(value, expected):
    assert parse_domain(value) == expected


@pytest.mark.parametrize("bad", ["localhost", "", "https://", "bad_name.com"])
def test_parse_domain_rejects(bad):
    with pytest.raises(ValueError):
        parse_domain(bad)


def by_fuzzer(domain, fuzzer, **kw):
    return {c.domain for c in generate(domain, fuzzers=[fuzzer], **kw)}


def test_typo_fuzzers():
    assert "patm.com" in by_fuzzer("paytm.com", "omission")
    assert "payytm.com" in by_fuzzer("paytm.com", "repetition")
    assert "pyatm.com" in by_fuzzer("paytm.com", "transposition")
    assert "oaytm.com" in by_fuzzer("paytm.com", "replacement")  # o is next to p
    assert "paytmn.com" in by_fuzzer("paytm.com", "insertion")
    assert "paytmx.com" in by_fuzzer("paytm.com", "addition")
    assert "paytm.com" not in by_fuzzer("paytm.com", "omission")


def test_lookalike_fuzzers():
    homo = by_fuzzer("paytm.com", "homoglyph")
    assert {"paytrn.com", "pay7m.com"} <= homo
    assert "flipkart.com" in by_fuzzer("fiipkart.com", "homoglyph")  # i <-> l look alike
    assert "pay-tm.com" in by_fuzzer("paytm.com", "hyphenation")
    assert "pay.tm.com" in by_fuzzer("paytm.com", "dot-insertion")
    assert "peytm.com" in by_fuzzer("paytm.com", "vowel-swap")
    assert "qaytm.com" in by_fuzzer("paytm.com", "bitsquatting")  # 'p' ^ 1 == 'q'


def test_idn_homoglyph_uses_punycode():
    cands = generate("paytm.com", fuzzers=["idn-homoglyph"])
    assert cands, "expected unicode lookalikes"
    for c in cands:
        assert c.domain.startswith("xn--")
        assert c.display != c.domain
        assert c.display.encode("idna").decode() == c.domain
    assert any(c.display == "pаytm.com" for c in cands)  # Cyrillic 'а'


def test_tld_swap_and_keywords():
    tlds = by_fuzzer("paytm.com", "tld-swap", tlds=["in", "co.in", "com", "xyz"])
    assert tlds == {"paytm.in", "paytm.co.in", "paytm.xyz"}
    kw = by_fuzzer("paytm.com", "keyword", keywords=["kyc"])
    assert kw == {"paytm-kyc.com", "paytmkyc.com", "kyc-paytm.com", "kycpaytm.com"}


def test_all_output_is_valid_and_unique():
    cands = generate("paytm.com")
    domains = [c.domain for c in cands]
    assert len(domains) == len(set(domains))
    assert "paytm.com" not in domains
    assert all(is_valid_domain(d) for d in domains)
    assert {c.fuzzer for c in cands} == set(ALL_FUZZERS)


def test_unknown_fuzzer():
    with pytest.raises(ValueError, match="Unknown fuzzer"):
        generate("paytm.com", fuzzers=["nope"])


@pytest.mark.parametrize("d,ok", [("a.com", True), ("-a.com", False), ("a-.com", False), ("a..com", False), ("a" * 64 + ".com", False)])
def test_is_valid_domain(d, ok):
    assert is_valid_domain(d) is ok
