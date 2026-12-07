"""Turn raw check results into a 0-100 risk score with human-readable reasons."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

HIGH, MEDIUM, LOW, PARKED, AVAILABLE, BRAND = "high", "medium", "low", "parked", "available", "brand-owned"
REGISTERED = "registered"  # exists, but the website wasn't inspected (run with --http)
UNKNOWN = "unknown"  # DNS lookup failed, so we can't say
LEVEL_ORDER = [HIGH, MEDIUM, LOW, REGISTERED, PARKED, UNKNOWN, BRAND, AVAILABLE]

RISKY_FUZZERS = {"idn-homoglyph": 10, "homoglyph": 8, "keyword": 8, "dot-insertion": 6}


@dataclass
class Assessment:
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)


def _host(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def assess(
    *,
    fuzzer: str,
    registered: bool,
    has_mx: bool = False,
    http_status: int | None = None,
    final_url: str = "",
    has_login_form: bool = False,
    mentions_brand: bool = False,
    cert_valid: bool | None = None,
    registered_on: datetime | None = None,
    original_domain: str = "",
    web_checked: bool = True,
    now: datetime | None = None,
) -> Assessment:
    if not registered:
        return Assessment(0, AVAILABLE, ["Not registered. The brand could register it defensively."])

    now = now or datetime.now(timezone.utc)
    final_host = _host(final_url)
    if original_domain and final_host and (final_host == original_domain or final_host.endswith("." + original_domain)):
        return Assessment(5, BRAND, [f"Redirects to the official site ({final_host}), likely owned by the brand."])

    score, reasons = 30, ["Registered (resolves in DNS)"]
    if has_mx:
        score += 10
        reasons.append("Has mail servers (MX), so it can send phishing email")
    if http_status is not None and http_status < 400:
        score += 10
        reasons.append(f"Website is live (HTTP {http_status})")
    if has_login_form:
        score += 25
        reasons.append("Page asks for passwords / OTP / card details")
    if mentions_brand:
        score += 15
        reasons.append("Page mentions the brand name")
    if cert_valid is False:
        score += 5
        reasons.append("Invalid TLS certificate")
    if registered_on is not None:
        age = (now - registered_on).days
        if age < 30:
            score += 25
            reasons.append(f"Registered only {age} days ago")
        elif age < 180:
            score += 15
            reasons.append(f"Registered {age} days ago")
        elif age < 365:
            score += 5
            reasons.append(f"Registered {age} days ago")
    if fuzzer in RISKY_FUZZERS:
        score += RISKY_FUZZERS[fuzzer]
        reasons.append(f"Deceptive pattern: {fuzzer}")

    score = min(score, 100)
    if not web_checked:
        level = REGISTERED  # DNS-only scan: we know it exists, not what it hosts
    elif http_status is None and not has_mx:
        level = PARKED if score < 70 else HIGH
    else:
        level = HIGH if score >= 70 else MEDIUM if score >= 45 else LOW
    return Assessment(score, level, reasons)
