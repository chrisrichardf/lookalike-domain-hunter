"""Write results as JSON, CSV and a self-contained HTML report."""

from __future__ import annotations

import csv
import json
import os
from collections import Counter
from datetime import datetime, timezone
from html import escape

from .scan import Result
from .scoring import LEVEL_ORDER

CSV_FIELDS = [
    "domain", "display", "fuzzer", "registered", "level", "score", "ips", "mx", "http_status", "final_url",
    "title", "has_login_form", "mentions_brand", "cert_valid", "registered_on", "new_since_baseline", "reasons",
]


def write_json(path: str, original: str, results: list[Result], meta: dict | None = None) -> None:
    payload = {
        "original": original,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **(meta or {}),
        "results": [r.to_dict() for r in results],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def write_csv(path: str, results: list[Result]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in results:
            row = r.to_dict()
            for key in ("ips", "mx", "reasons"):
                row[key] = "; ".join(row[key])
            w.writerow(row)


_CSS = """
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8d96a0;--high:#f85149;--medium:#d29922;--low:#58a6ff;--ok:#3fb950;--grey:#6e7681}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1280px;margin:0 auto;padding:28px 24px 60px}h1{margin:0;font-size:24px}h1 code{color:var(--high)}
.sub{color:var(--muted);margin:4px 0 22px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:22px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px;line-height:1.1}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card.high b{color:var(--high)}.card.medium b{color:var(--medium)}.card.fresh b{color:var(--ok)}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.bar button{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:999px;padding:5px 12px;cursor:pointer;font:inherit;font-size:13px}
.bar button.on{border-color:var(--fg)}.bar input{margin-left:auto;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:6px 10px;min-width:240px;font:inherit}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;cursor:pointer;user-select:none;white-space:nowrap}
tr:last-child td{border-bottom:0}td.dom{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.puny{display:block;color:var(--muted);font-size:11px}.muted{color:var(--muted)}
.lvl{display:inline-block;min-width:84px;text-align:center;border-radius:6px;padding:2px 8px;font-weight:700;font-size:12px;color:#0d1117}
.lvl.high{background:var(--high)}.lvl.medium{background:var(--medium)}.lvl.low{background:var(--low)}
.lvl.registered,.lvl.parked{background:var(--grey);color:#fff}.lvl.brand-owned{background:var(--ok)}.lvl.available{background:transparent;color:var(--muted);border:1px solid var(--line)}
.score{font-variant-numeric:tabular-nums;color:var(--muted);font-size:12px;margin-left:6px}
.tag{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 6px;font-size:12px;color:var(--muted)}
.new{display:inline-block;background:var(--ok);color:#0d1117;border-radius:4px;padding:0 6px;font-size:11px;font-weight:700;margin-left:6px}
ul.r{margin:0;padding-left:16px;color:var(--muted);font-size:12.5px}
img.shot{width:150px;border-radius:6px;border:1px solid var(--line);display:block}
footer{color:var(--muted);font-size:12px;margin-top:18px}
"""

_JS = """
const rows=[...document.querySelectorAll('tbody tr')];let level='risky';
function apply(){const q=document.getElementById('q').value.toLowerCase();
rows.forEach(r=>{const l=r.dataset.level;const okL=level==='all'||(level==='risky'?!['available','brand-owned'].includes(l):l===level);
r.style.display=okL&&r.textContent.toLowerCase().includes(q)?'':'none'});}
document.querySelectorAll('.bar button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.bar button').forEach(x=>x.classList.remove('on'));b.classList.add('on');level=b.dataset.f;apply()});
document.getElementById('q').oninput=apply;
document.querySelectorAll('th[data-k]').forEach((th,i)=>{let dir=-1;th.onclick=()=>{dir=-dir;const k=th.dataset.k;const tb=document.querySelector('tbody');
rows.sort((a,b)=>{const x=a.dataset[k],y=b.dataset[k];return(isNaN(x)||isNaN(y)?x.localeCompare(y):x-y)*dir}).forEach(r=>tb.appendChild(r))}});
apply();
"""


def _row(r: Result, out_dir: str) -> str:
    dom = escape(r.display)
    if r.display != r.domain:
        dom += f'<span class="puny">{escape(r.domain)}</span>'
    if r.new_since_baseline:
        dom += '<span class="new">NEW</span>'
    if r.http_status:
        site = f'<span class="tag">HTTP {r.http_status}</span> {escape(r.title) or "<span class=muted>(no title)</span>"}'
        if r.final_url and r.final_url.rstrip("/") not in (f"https://{r.domain}", f"http://{r.domain}"):
            site += f'<br><span class="muted">→ {escape(r.final_url[:80])}</span>'
    elif r.registered:
        site = '<span class="muted">no website / not checked</span>'
    else:
        site = ""
    flags = []
    if r.has_login_form:
        flags.append("🔑 login form")
    if r.mentions_brand:
        flags.append("🏷 brand name")
    if r.cert_valid is False:
        flags.append("⚠ bad TLS")
    shot = ""
    if r.screenshot:
        rel = os.path.relpath(r.screenshot, out_dir) if out_dir else r.screenshot
        shot = f'<a href="{escape(rel)}"><img class="shot" loading="lazy" src="{escape(rel)}" alt=""></a>'
    reasons = "".join(f"<li>{escape(x)}</li>" for x in r.reasons)
    ips = escape(", ".join(r.ips[:3]) + (" …" if len(r.ips) > 3 else ""))
    order = LEVEL_ORDER.index(r.level) if r.level in LEVEL_ORDER else 99
    return (
        f'<tr data-level="{escape(r.level)}" data-score="{r.score}" data-domain="{escape(r.domain)}" '
        f'data-fuzzer="{escape(r.fuzzer)}" data-reg="{escape(r.registered_on)}" data-lvl="{order}">'
        f'<td><span class="lvl {escape(r.level)}">{escape(r.level)}</span><span class="score">{r.score}</span></td>'
        f'<td class="dom">{dom}</td><td><span class="tag">{escape(r.fuzzer)}</span></td>'
        f'<td>{site}<div class="muted">{" · ".join(flags)}</div></td>'
        f'<td class="muted">{ips}{"<br>MX ✓" if r.mx else ""}</td><td class="muted">{escape(r.registered_on)}</td>'
        f'<td><ul class="r">{reasons}</ul></td><td>{shot}</td></tr>'
    )


def write_html(path: str, original: str, results: list[Result], meta: dict | None = None) -> None:
    meta = meta or {}
    levels = Counter(r.level for r in results)
    registered = sum(r.registered for r in results)
    new = sum(r.new_since_baseline for r in results)
    out_dir = os.path.dirname(os.path.abspath(path))
    cards = [
        ("", len(results), "Lookalikes checked"),
        ("", registered, "Registered"),
        ("high", levels.get("high", 0), "High risk"),
        ("medium", levels.get("medium", 0), "Medium risk"),
    ]
    if meta.get("baseline"):
        cards.append(("fresh", new, "New since last scan"))
    cards_html = "".join(f'<div class="card {c}"><b>{n}</b><span>{escape(t)}</span></div>' for c, n, t in cards)
    filters = [("risky", "Registered"), ("high", "High"), ("medium", "Medium"), ("low", "Low"),
               ("parked", "Parked"), ("brand-owned", "Brand-owned"), ("available", "Available"), ("all", "All")]
    buttons = "".join(
        f'<button data-f="{f}" class="{"on" if f == "risky" else ""}">{label} ({len(results) if f == "all" else registered if f == "risky" else levels.get(f, 0)})</button>'
        for f, label in filters
    )
    checks_run = ", ".join(meta.get("checks", ["dns"]))
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lookalike domains for {escape(original)}</title><style>{_CSS}</style></head><body><div class="wrap">
<h1>Lookalike domains for <code>{escape(original)}</code></h1>
<p class="sub">Generated {escape(datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC"))} · checks: {escape(checks_run)}</p>
<div class="cards">{cards_html}</div>
<div class="bar">{buttons}<input id="q" placeholder="Filter by domain, title, IP…" aria-label="Filter"></div>
<table><thead><tr><th data-k="score">Risk</th><th data-k="domain">Domain</th><th data-k="fuzzer">Technique</th><th>Website</th><th>IPs</th><th data-k="reg">Registered</th><th>Why</th><th>Screenshot</th></tr></thead>
<tbody>{"".join(_row(r, out_dir) for r in results)}</tbody></table>
<footer>Made with Lookalike Domain Hunter. Passive checks only (DNS, one HTTP GET, RDAP). Verify before reporting: report phishing to the registrar, the hosting provider and CERT-In.</footer>
</div><script>{_JS}</script></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
