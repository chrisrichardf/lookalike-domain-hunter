"""Passive checks on a candidate domain: DNS, one web request, registration date.

Everything here is read-only and polite: one lookup / one GET per domain.
Each check is a plain function so it can be swapped for a fake in tests.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import unescape

USER_AGENT = "Mozilla/5.0 (compatible; LookalikeDomainHunter/1.0; +https://github.com/)"
MAX_BODY = 512 * 1024

try:  # Optional: MX lookups need dnspython.
    import dns.resolver as _dns_resolver  # type: ignore
except ImportError:  # pragma: no cover - depends on environment
    _dns_resolver = None


@dataclass
class DnsResult:
    ips: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def registered(self) -> bool:
        return bool(self.ips or self.mx)


@dataclass
class HttpResult:
    status: int | None = None
    final_url: str = ""
    title: str = ""
    has_login_form: bool = False
    mentions_brand: bool = False
    cert_valid: bool | None = None
    error: str = ""


def resolve(domain: str) -> DnsResult:
    """A/AAAA via the system resolver, MX via dnspython when installed."""
    res = DnsResult()
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        res.ips = sorted({info[4][0] for info in infos})
    except socket.gaierror as e:
        res.error = "NXDOMAIN" if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)) else str(e)
    except OSError as e:
        res.error = str(e)
    if _dns_resolver is not None:
        try:
            answers = _dns_resolver.resolve(domain, "MX", lifetime=4)
            res.mx = sorted(str(r.exchange).rstrip(".") for r in answers)
        except Exception:  # noqa: BLE001 - any DNS failure just means "no MX"
            pass
    return res


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
_LOGINISH_RE = re.compile(r"\b(otp|one[- ]time password|upi pin|mpin|card number|cvv|net ?banking|login|sign in|kyc)\b", re.I)


def _get(url: str, timeout: float, verify: bool):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
    return urllib.request.urlopen(req, timeout=timeout, context=ctx)


def fetch(domain: str, brand: str, timeout: float = 6.0) -> HttpResult:
    """GET the homepage over HTTPS (then HTTP) and look for signs of phishing."""
    out = HttpResult()
    attempts = [(f"https://{domain}/", True), (f"https://{domain}/", False), (f"http://{domain}/", True)]
    for url, verify in attempts:
        try:
            with _get(url, timeout, verify) as resp:
                body = resp.read(MAX_BODY).decode(resp.headers.get_content_charset() or "utf-8", "replace")
                out.status = resp.status
                out.final_url = resp.geturl()
        except urllib.error.HTTPError as e:
            out.status, out.final_url, body = e.code, url, ""
        except ssl.SSLError as e:
            out.error = f"TLS: {e.reason or e}"
            if url.startswith("https") and verify:
                out.cert_valid = False
            continue
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLError) and verify and url.startswith("https"):
                out.cert_valid = False
                out.error = f"TLS: {e.reason}"
                continue
            out.error = str(e.reason)
            continue
        except (OSError, ValueError) as e:
            out.error = str(e)
            continue

        if url.startswith("https") and verify:
            out.cert_valid = True
        m = _TITLE_RE.search(body)
        out.title = re.sub(r"\s+", " ", unescape(m.group(1))).strip()[:200] if m else ""
        out.has_login_form = bool(_PASSWORD_RE.search(body)) or len(_LOGINISH_RE.findall(body)) >= 3
        out.mentions_brand = brand.lower() in body.lower()
        out.error = ""
        return out
    return out


def registration_date(domain: str, timeout: float = 8.0) -> datetime | None:
    """Ask RDAP (the modern WHOIS) when the domain was registered."""
    url = f"https://rdap.org/domain/{domain}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(MAX_BODY))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    return parse_rdap_registration(data)


def parse_rdap_registration(data: dict) -> datetime | None:
    for ev in data.get("events", []) or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            try:
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except ValueError:
                return None
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def take_screenshot(url: str, path: str, timeout_ms: int = 15000) -> bool:
    """Optional: needs `pip install playwright && playwright install chromium`."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 800}, ignore_https_errors=True,
                                    java_script_enabled=False)  # don't run attacker scripts
            page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            page.screenshot(path=path)
            browser.close()
        return True
    except Exception:  # noqa: BLE001 - screenshots are best effort
        return False
