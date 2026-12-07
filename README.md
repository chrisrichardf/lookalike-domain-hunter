# 🎣 Lookalike Domain Hunter

Give it a brand's domain (`paytm.com`, `sbi.co.in`, your college's site) and it generates **hundreds of lookalike domains** attackers could use for phishing: typos, lookalike characters, Cyrillic homoglyphs, `-kyc` / `-refund` combos, other TLDs. Then it checks which ones are **actually registered and live**, and ranks them by risk.

Brand-protection companies sell this as a service. This is a dependency-free, open-source version.

![Sample report (simulated data for a fictional brand)](docs/sample-report.png)
<sub>Sample report for a fictional brand, made with simulated data (documentation IP ranges).</sub>

## What it finds

**14 lookalike techniques**

| Technique | `paytm.com` becomes | Why attackers use it |
|---|---|---|
| homoglyph | `paytrn.com`, `pay7m.com` | `rn` looks like `m` in most fonts |
| idn-homoglyph | `pаytm.com` → `xn--pytm-…` | Cyrillic `а` is pixel-identical to Latin `a` |
| keyword | `paytm-kyc.com`, `paytmrefund.com` | "KYC update" and "refund" scams are common in India |
| tld-swap | `paytm.in`, `paytm.xyz` | Same name, different ending |
| dot-insertion | `pay.tm.com` | Reads correctly, but the attacker owns `tm.com` |
| omission / repetition / transposition | `patm.com`, `payytm.com`, `pyatm.com` | Typing mistakes |
| replacement / insertion | `oaytm.com`, `paytmn.com` | Neighbouring keys on a QWERTY keyboard |
| vowel-swap / hyphenation / addition | `peytm.com`, `pay-tm.com`, `paytms.com` | Small changes nobody notices |
| bitsquatting | `qaytm.com` | A single flipped bit in faulty RAM sends real traffic here |

**Checks on each lookalike** (all passive):

- **DNS**: is it registered? Does it have mail servers (MX) to send phishing email?
- **Website**: one GET request. Live? Page title? Does it ask for **passwords, OTP, UPI PIN or card details**? Does it mention the brand? Valid TLS certificate? Does it just redirect to the real brand (= brand-owned, not a threat)?
- **Registration date** via RDAP (the modern WHOIS): a lookalike registered 3 days ago with a login form is a red flag.
- **Screenshots** of live sites (optional, JavaScript disabled so attacker scripts never run).

Each domain gets a **0–100 risk score** with the reasons spelled out, and is labelled `high`, `medium`, `low`, `parked`, `brand-owned`, `available`, or `unknown` (DNS failed, so no guess).

**Monitoring mode:** pass last week's JSON as `--baseline` and newly registered lookalikes get a **NEW** badge. Run it on a schedule and you have an early-warning system.

## Quick start

```bash
git clone https://github.com/chrisrichardf/lookalike-domain-hunter
cd lookalike-domain-hunter
pip install -e .            # no dependencies; Python 3.10+

# 1. Just list lookalikes (no network)
hunter paytm.com

# 2. Which ones are registered? (DNS only, fast)
hunter paytm.com --check

# 3. Full investigation with HTML/JSON/CSV reports
hunter paytm.com --http --rdap -o reports/paytm

# 4. Next week: what's new?
hunter paytm.com --http --rdap -o reports/paytm-week2 --baseline reports/paytm.json
```

Useful options:

```
--fuzzers homoglyph,idn-homoglyph,keyword   pick techniques
--keywords kyc,refund,cashback              your own scam words
--tlds in,co.in,com,xyz                     TLDs to try
--screenshots                               needs: pip install -e ".[screenshots]" && playwright install chromium
--only-registered                           smaller reports
--workers 40 --timeout 5                    speed / patience
```

`pip install -e ".[mx]"` adds MX (mail server) lookups via dnspython.

**Windows: `hunter` is not recognized?** pip installs `hunter.exe` into Python's `Scripts` folder, which is often not on PATH (pip prints a warning naming the folder). Either add that folder to your user PATH and open a new terminal, or run the module directly, which always works:

```powershell
python -m hunter paytm.com --check
```

## Run the tests

```bash
pip install -e ".[dev]"     # installs pytest
pytest -q                   # 39 tests, fully offline
```

## Project structure

```
hunter/permutations.py   14 fuzzers + domain parsing (handles co.in, co.uk, …)
hunter/checks.py         DNS, HTTP fetch + phishing-page heuristics, RDAP, screenshots
hunter/scoring.py        Risk score with human-readable reasons
hunter/scan.py           Parallel scanner (thread pool), baseline diff
hunter/report.py         HTML (filter/sort, no external assets), JSON, CSV
hunter/cli.py            Command line
tests/                   39 tests, fully offline (fake DNS, local HTTP server)
```

Engineering details worth talking about:

- **Zero dependencies.** DNS, HTTP, TLS and RDAP all use the Python standard library. dnspython and Playwright are optional extras.
- **Injectable checks.** The scanner takes resolver/fetcher/RDAP functions as parameters, so the whole pipeline is tested offline with a fake internet, and the HTTP code is tested against a local server.
- **Doesn't lie when the network is broken.** If DNS itself fails, every domain would look "available". The CLI checks DNS first and refuses to run. A per-domain timeout or SERVFAIL is reported as `unknown`, not `available`.
- **Treats attacker content as hostile.** Page titles from phishing sites are HTML-escaped in the report (there's a test with a `<script>` title), screenshots run with JavaScript disabled, and response bodies are capped at 512 KB.
- **IDN handling.** Unicode lookalikes are converted to punycode for DNS, and the report shows both the version a victim sees and the real `xn--` domain.

## Responsible use

This tool only does what any browser does: DNS lookups and one page load per domain. Use it to protect brands you own or have permission to monitor. If you find a phishing site, report it to the domain's **registrar** and **hosting provider** (abuse contacts are in the RDAP data), to **CERT-In** (incident@cert-in.org.in), and to Google Safe Browsing. Don't attack or overload anything.

## Related work

[dnstwist](https://github.com/elceef/dnstwist) is the well-known tool in this space. This project is a from-scratch take with India-focused scam keywords, a scoring model with explanations, baseline monitoring and an offline-tested architecture.

## License

MIT
