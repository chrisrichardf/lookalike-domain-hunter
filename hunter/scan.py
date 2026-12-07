"""Run the checks over all candidates in parallel and collect results."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import checks
from .permutations import Candidate, parse_domain
from .scoring import assess


@dataclass
class Result:
    domain: str
    display: str
    fuzzer: str
    registered: bool = False
    ips: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    http_status: int | None = None
    final_url: str = ""
    title: str = ""
    has_login_form: bool = False
    mentions_brand: bool = False
    cert_valid: bool | None = None
    registered_on: str = ""
    screenshot: str = ""
    score: int = 0
    level: str = "available"
    reasons: list[str] = field(default_factory=list)
    new_since_baseline: bool = False
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanOptions:
    http: bool = False
    rdap: bool = False
    screenshots_dir: str | None = None
    workers: int = 20
    timeout: float = 6.0


class Scanner:
    """Checks are injectable so tests (and demos) can run fully offline."""

    def __init__(
        self,
        original: str,
        options: ScanOptions | None = None,
        resolver: Callable[[str], checks.DnsResult] | None = None,
        fetcher: Callable[..., checks.HttpResult] | None = None,
        rdap: Callable[[str], datetime | None] | None = None,
        screenshotter: Callable[[str, str], bool] | None = None,
        now: datetime | None = None,
    ):
        name, suffix = parse_domain(original)
        self.brand = name
        self.original = f"{name}.{suffix}"
        self.opt = options or ScanOptions()
        self.resolver = resolver or checks.resolve
        self.fetcher = fetcher or checks.fetch
        self.rdap = rdap or checks.registration_date
        self.screenshotter = screenshotter or checks.take_screenshot
        self.now = now or datetime.now(timezone.utc)

    def check_one(self, cand: Candidate) -> Result:
        r = Result(domain=cand.domain, display=cand.display or cand.domain, fuzzer=cand.fuzzer)
        try:
            dns = self.resolver(cand.domain)
        except Exception as e:  # noqa: BLE001
            r.error = f"dns: {e}"
            dns = checks.DnsResult()
        r.ips, r.mx, r.registered = dns.ips, dns.mx, dns.registered
        if not dns.registered and dns.error and dns.error != "NXDOMAIN":
            # A timeout or SERVFAIL is not proof the domain is free.
            r.error = r.error or f"dns: {dns.error}"
            r.level, r.reasons = "unknown", [f"DNS lookup failed ({dns.error}); retry later"]
            return r

        reg_dt = None
        if r.registered and self.opt.http:
            http = self.fetcher(cand.domain, self.brand, self.opt.timeout)
            r.http_status, r.final_url, r.title = http.status, http.final_url, http.title
            r.has_login_form, r.mentions_brand, r.cert_valid = http.has_login_form, http.mentions_brand, http.cert_valid
            if http.error and not http.status:
                r.error = http.error
        if r.registered and self.opt.rdap:
            reg_dt = self.rdap(cand.domain)
            r.registered_on = reg_dt.date().isoformat() if reg_dt else ""

        a = assess(
            fuzzer=r.fuzzer, registered=r.registered, has_mx=bool(r.mx), http_status=r.http_status,
            final_url=r.final_url, has_login_form=r.has_login_form, mentions_brand=r.mentions_brand,
            cert_valid=r.cert_valid, registered_on=reg_dt, original_domain=self.original,
            web_checked=self.opt.http, now=self.now,
        )
        r.score, r.level, r.reasons = a.score, a.level, a.reasons

        if self.opt.screenshots_dir and r.http_status and r.http_status < 400 and r.level not in ("brand-owned",):
            os.makedirs(self.opt.screenshots_dir, exist_ok=True)
            path = os.path.join(self.opt.screenshots_dir, f"{cand.domain}.png")
            if self.screenshotter(r.final_url or f"http://{cand.domain}/", path):
                r.screenshot = path
        return r

    def run(self, candidates: list[Candidate], progress: Callable[[int, int], None] | None = None) -> list[Result]:
        results: list[Result] = []
        # Screenshots drive a browser, so keep that part sequential-ish.
        workers = 1 if self.opt.screenshots_dir else max(1, self.opt.workers)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(self.check_one, c) for c in candidates]
            for i, fut in enumerate(as_completed(futures), 1):
                results.append(fut.result())
                if progress:
                    progress(i, len(candidates))
        results.sort(key=lambda r: (-r.score, not r.registered, r.domain))
        return results


def mark_new(results: list[Result], baseline: list[dict]) -> int:
    """Flag domains registered now that were unregistered (or unseen) in a previous scan."""
    previously = {row["domain"] for row in baseline if row.get("registered")}
    count = 0
    for r in results:
        if r.registered and r.domain not in previously:
            r.new_since_baseline = True
            count += 1
    return count
