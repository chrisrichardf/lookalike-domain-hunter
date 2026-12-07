"""Command line interface: `python -m hunter paytm.com --check --http -o reports/paytm`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

from . import __version__, checks
from .permutations import ALL_FUZZERS, DEFAULT_KEYWORDS, DEFAULT_TLDS, generate, parse_domain
from .report import write_csv, write_html, write_json
from .scan import ScanOptions, Scanner, mark_new

COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[94m", "brand-owned": "\033[92m"}
RESET = "\033[0m"


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hunter",
        description="Find lookalike (typosquat / phishing) domains of a brand and check which ones are live.",
        epilog="Example: python -m hunter paytm.com --check --http --rdap -o reports/paytm",
    )
    p.add_argument("domain", help="brand domain or URL, e.g. paytm.com")
    p.add_argument("--fuzzers", type=_csv, help=f"comma list (default: all). Options: {', '.join(ALL_FUZZERS)}")
    p.add_argument("--tlds", type=_csv, help=f"TLDs for tld-swap (default: {len(DEFAULT_TLDS)} common ones)")
    p.add_argument("--keywords", type=_csv, help="words for keyword combos, e.g. kyc,login,refund")
    p.add_argument("--no-keywords", action="store_true", help="skip keyword combos")
    p.add_argument("--check", action="store_true", help="look up DNS to see which lookalikes are registered")
    p.add_argument("--http", action="store_true", help="also fetch each registered site (implies --check)")
    p.add_argument("--rdap", action="store_true", help="also look up registration dates (implies --check)")
    p.add_argument("--screenshots", action="store_true", help="screenshot live sites (needs playwright; implies --http)")
    p.add_argument("--baseline", help="previous JSON report: flag domains registered since then")
    p.add_argument("--only-registered", action="store_true", help="leave unregistered domains out of the reports")
    p.add_argument("--limit", type=int, help="check at most N candidates (handy for quick tests)")
    p.add_argument("--workers", type=int, default=20, help="parallel lookups (default 20)")
    p.add_argument("--timeout", type=float, default=6.0, help="per-request timeout in seconds")
    p.add_argument("-o", "--output", help="output path prefix, writes PREFIX.html/.json/.csv")
    p.add_argument("--format", type=_csv, default=["html", "json", "csv"], help="report formats (default html,json,csv)")
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.screenshots:
        args.http = True
    if args.http or args.rdap:
        args.check = True

    try:
        name, suffix = parse_domain(args.domain)
        keywords = [] if args.no_keywords else (args.keywords or DEFAULT_KEYWORDS)
        candidates = generate(args.domain, fuzzers=args.fuzzers, tlds=args.tlds, keywords=keywords)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    original = f"{name}.{suffix}"
    if args.limit:
        candidates = candidates[: args.limit]

    log = (lambda *a, **k: None) if args.quiet else (lambda *a, **k: print(*a, **k, file=sys.stderr))
    by_fuzzer = Counter(c.fuzzer for c in candidates)
    log(f"{len(candidates)} lookalikes for {original}: " + ", ".join(f"{k} {v}" for k, v in by_fuzzer.most_common()))

    if not args.check:
        for c in candidates:
            print(f"{c.fuzzer:14} {c.domain}" + (f"   ({c.display})" if c.display else ""))
        log("\nAdd --check to see which are registered, --http to inspect the websites.")
        return 0

    # If DNS itself is broken, every lookalike would look "available". Refuse instead of lying.
    if not any(checks.resolve(d).registered for d in ("example.com", "iana.org")):
        print("error: DNS isn't working on this machine (even example.com didn't resolve). "
              "Check your internet connection and try again.", file=sys.stderr)
        return 3

    out_dir = os.path.dirname(os.path.abspath(args.output)) if args.output else os.getcwd()
    shots = os.path.join(out_dir, "screenshots") if args.screenshots else None
    scanner = Scanner(args.domain, ScanOptions(http=args.http, rdap=args.rdap, screenshots_dir=shots,
                                               workers=args.workers, timeout=args.timeout))

    def progress(i: int, n: int) -> None:
        if not args.quiet and (i == n or i % 25 == 0):
            print(f"\r  checked {i}/{n}", end="" if i < n else "\n", file=sys.stderr, flush=True)

    results = scanner.run(candidates, progress)

    meta = {"checks": ["dns"] + (["http"] if args.http else []) + (["rdap"] if args.rdap else [])}
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as f:
            new = mark_new(results, json.load(f).get("results", []))
        meta["baseline"] = os.path.basename(args.baseline)
        log(f"{new} newly registered since {args.baseline}")

    registered = [r for r in results if r.registered]
    log(f"\n{len(registered)} of {len(results)} lookalikes are registered.\n")
    tty = sys.stdout.isatty()
    for r in registered[:40]:
        color = COLORS.get(r.level, "") if tty else ""
        extra = f"  {r.title[:50]}" if r.title else ""
        print(f"{color}{r.level:12}{RESET if color else ''} {r.score:3}  {r.display:32} {r.fuzzer:14}{extra}")
    if len(registered) > 40:
        print(f"... and {len(registered) - 40} more (see the report)")

    if args.output:
        os.makedirs(out_dir, exist_ok=True)
        rows = registered if args.only_registered else results
        written = []
        if "json" in args.format:
            write_json(args.output + ".json", original, rows, meta)
            written.append(args.output + ".json")
        if "csv" in args.format:
            write_csv(args.output + ".csv", rows)
            written.append(args.output + ".csv")
        if "html" in args.format:
            write_html(args.output + ".html", original, rows, meta)
            written.append(args.output + ".html")
        log("\nReports: " + ", ".join(written))
    return 0


if __name__ == "__main__":
    sys.exit(main())
