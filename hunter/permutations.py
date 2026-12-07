"""Generate lookalike domains for a brand domain.

Each generator ("fuzzer") models one trick attackers use: typos, characters
that look alike, swapped TLDs, scary keywords like "-kyc" and so on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator
from urllib.parse import urlsplit

# Common two-level public suffixes. Enough for typical brands; not a full PSL.
MULTI_LEVEL_SUFFIXES = {
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "gov.in", "res.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.za",
    "com.br", "com.sg", "com.my", "com.pk", "com.bd", "com.np", "com.lk", "co.id", "com.cn",
}

DEFAULT_TLDS = [
    "com", "in", "co.in", "net", "org", "co", "info", "app", "online", "site", "shop", "store",
    "xyz", "top", "live", "support", "help", "link", "click", "io", "me",
]

# Words phishers bolt onto brand names, with an Indian payments/banking slant.
DEFAULT_KEYWORDS = [
    "kyc", "login", "signin", "verify", "secure", "support", "help", "care", "customercare",
    "refund", "offer", "offers", "rewards", "reward", "cashback", "bonus", "update", "account",
    "pay", "payment", "bank", "app", "official", "online", "service", "helpline",
]

QWERTY = {
    "1": "2q", "2": "3wq1", "3": "4ew2", "4": "5re3", "5": "6tr4", "6": "7yt5", "7": "8uy6", "8": "9iu7",
    "9": "0oi8", "0": "po9", "q": "12wa", "w": "3esaq2", "e": "4rdsw3", "r": "5tfde4", "t": "6ygfr5",
    "y": "7uhgt6", "u": "8ijhy7", "i": "9okju8", "o": "0plki9", "p": "lo0", "a": "qwsz", "s": "edxzaw",
    "d": "rfcxse", "f": "tgvcdr", "g": "yhbvft", "h": "ujnbgy", "j": "ikmnhu", "k": "olmji", "l": "kop",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}

# ASCII lookalikes: work in any TLD and in email/SMS where fonts make them hard to spot.
ASCII_HOMOGLYPHS = {
    "a": ["4"], "b": ["6", "lb", "d"], "d": ["cl", "b"], "e": ["3"], "g": ["9", "q"], "i": ["1", "l", "j"],
    "l": ["1", "i"], "m": ["rn", "nn"], "n": ["m", "r"], "o": ["0"], "q": ["g"], "s": ["5"],
    "t": ["7"], "u": ["v"], "v": ["u"], "w": ["vv"], "z": ["2"],
}
# Multi-character lookalikes in the other direction.
ASCII_SEQUENCE_HOMOGLYPHS = {"rn": "m", "vv": "w", "cl": "d", "nn": "m", "ii": "u"}

# Unicode lookalikes (Cyrillic/Greek). These become punycode "xn--" domains.
UNICODE_HOMOGLYPHS = {
    "a": ["а", "ɑ"], "c": ["с", "ϲ"], "d": ["ԁ"], "e": ["е"], "h": ["һ"], "i": ["і"], "j": ["ј"],
    "k": ["κ"], "l": ["ӏ"], "n": ["ո"], "o": ["о", "ο"], "p": ["р"], "q": ["ԛ"], "s": ["ѕ"],
    "u": ["υ"], "v": ["ѵ"], "w": ["ԝ"], "x": ["х"], "y": ["у"],
}

VOWELS = "aeiou"
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


@dataclass(frozen=True)
class Candidate:
    domain: str          # ASCII / punycode form, what DNS sees
    fuzzer: str          # which trick produced it
    display: str = ""    # Unicode form for IDN homoglyphs (what a victim sees)

    def to_dict(self) -> dict:
        return {"domain": self.domain, "fuzzer": self.fuzzer, "display": self.display or self.domain}


def parse_domain(value: str) -> tuple[str, str]:
    """Split user input into (name, suffix): 'https://www.paytm.co.in/x' -> ('paytm', 'co.in')."""
    value = value.strip().lower()
    if "://" not in value:
        value = "//" + value
    host = (urlsplit(value).hostname or "").strip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    if len(parts) < 2 or not all(parts):
        raise ValueError(f"Not a domain: {value!r}")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_LEVEL_SUFFIXES:
        name, suffix = parts[-3], ".".join(parts[-2:])
    else:
        name, suffix = parts[-2], parts[-1]
    if not LABEL_RE.match(name):
        raise ValueError(f"Unsupported domain label: {name!r}")
    return name, suffix


def is_valid_domain(domain: str) -> bool:
    if len(domain) > 253:
        return False
    labels = domain.split(".")
    return len(labels) >= 2 and all(LABEL_RE.match(lbl) for lbl in labels)


# --------------------------------------------------------------------------- fuzzers
# Each takes the name (without suffix) and yields new names.

def omission(name: str) -> Iterator[str]:
    for i in range(len(name)):
        yield name[:i] + name[i + 1:]


def repetition(name: str) -> Iterator[str]:
    for i, ch in enumerate(name):
        if ch.isalnum():
            yield name[:i] + ch + name[i:]


def transposition(name: str) -> Iterator[str]:
    for i in range(len(name) - 1):
        if name[i] != name[i + 1]:
            yield name[:i] + name[i + 1] + name[i] + name[i + 2:]


def replacement(name: str) -> Iterator[str]:
    for i, ch in enumerate(name):
        for k in QWERTY.get(ch, ""):
            yield name[:i] + k + name[i + 1:]


def insertion(name: str) -> Iterator[str]:
    for i, ch in enumerate(name):
        for k in QWERTY.get(ch, ""):
            yield name[:i] + k + name[i:]
            yield name[:i + 1] + k + name[i + 1:]


def addition(name: str) -> Iterator[str]:
    for k in "abcdefghijklmnopqrstuvwxyz0123456789":
        yield name + k


def homoglyph(name: str) -> Iterator[str]:
    for i, ch in enumerate(name):
        for g in ASCII_HOMOGLYPHS.get(ch, []):
            yield name[:i] + g.lower() + name[i + 1:]
    for seq, g in ASCII_SEQUENCE_HOMOGLYPHS.items():
        start = name.find(seq)
        while start != -1:
            yield name[:start] + g + name[start + len(seq):]
            start = name.find(seq, start + 1)


def vowel_swap(name: str) -> Iterator[str]:
    for i, ch in enumerate(name):
        if ch in VOWELS:
            for v in VOWELS:
                if v != ch:
                    yield name[:i] + v + name[i + 1:]


def hyphenation(name: str) -> Iterator[str]:
    for i in range(1, len(name)):
        if name[i - 1] != "-" and name[i] != "-":
            yield name[:i] + "-" + name[i:]


def bitsquatting(name: str) -> Iterator[str]:
    """Single bit flips caused by faulty memory: real traffic lands on these."""
    for i, ch in enumerate(name):
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit))
            if re.match(r"[a-z0-9-]", flipped):
                yield name[:i] + flipped + name[i + 1:]


def dot_insertion(name: str) -> Iterator[str]:
    """'paytm' -> 'pay.tm': looks right at a glance, but the attacker owns 'tm.<suffix>'."""
    for i in range(1, len(name)):
        if name[i - 1] != "-" and name[i] != "-":
            yield name[:i] + "." + name[i:]


Fuzzer = Callable[[str], Iterable[str]]

NAME_FUZZERS: dict[str, Fuzzer] = {
    "omission": omission,
    "repetition": repetition,
    "transposition": transposition,
    "replacement": replacement,
    "insertion": insertion,
    "addition": addition,
    "homoglyph": homoglyph,
    "vowel-swap": vowel_swap,
    "hyphenation": hyphenation,
    "bitsquatting": bitsquatting,
    "dot-insertion": dot_insertion,
}

ALL_FUZZERS = [*NAME_FUZZERS, "idn-homoglyph", "tld-swap", "keyword"]


def idn_homoglyph(name: str, suffix: str) -> Iterator[Candidate]:
    """Swap one letter for a Unicode lookalike (Cyrillic 'а' for Latin 'a')."""
    for i, ch in enumerate(name):
        for g in UNICODE_HOMOGLYPHS.get(ch, []):
            uni = name[:i] + g + name[i + 1:]
            try:
                ascii_label = uni.encode("idna").decode("ascii")
            except UnicodeError:
                continue
            yield Candidate(f"{ascii_label}.{suffix}", "idn-homoglyph", f"{uni}.{suffix}")


def keyword_combos(name: str, suffix: str, keywords: Iterable[str]) -> Iterator[str]:
    for kw in keywords:
        kw = kw.strip().lower()
        if not kw or kw == name:
            continue
        yield f"{name}-{kw}.{suffix}"
        yield f"{name}{kw}.{suffix}"
        yield f"{kw}-{name}.{suffix}"
        yield f"{kw}{name}.{suffix}"


def generate(
    domain: str,
    fuzzers: Iterable[str] | None = None,
    tlds: Iterable[str] | None = None,
    keywords: Iterable[str] | None = None,
) -> list[Candidate]:
    """All unique, valid lookalikes for `domain`, excluding the domain itself."""
    name, suffix = parse_domain(domain)
    original = f"{name}.{suffix}"
    wanted = list(fuzzers) if fuzzers else list(ALL_FUZZERS)
    unknown = set(wanted) - set(ALL_FUZZERS)
    if unknown:
        raise ValueError(f"Unknown fuzzer(s): {', '.join(sorted(unknown))}. Choose from: {', '.join(ALL_FUZZERS)}")

    seen: set[str] = {original}
    out: list[Candidate] = []

    def add(dom: str, fuzzer: str, display: str = "") -> None:
        dom = dom.lower()
        if dom in seen or not is_valid_domain(dom):
            return
        seen.add(dom)
        out.append(Candidate(dom, fuzzer, display))

    for fz in wanted:
        if fz in NAME_FUZZERS:
            for new_name in NAME_FUZZERS[fz](name):
                if new_name and new_name != name:
                    add(f"{new_name}.{suffix}", fz)
        elif fz == "idn-homoglyph":
            for c in idn_homoglyph(name, suffix):
                add(c.domain, c.fuzzer, c.display)
        elif fz == "tld-swap":
            for tld in tlds or DEFAULT_TLDS:
                tld = tld.strip(". ").lower()
                if tld and tld != suffix:
                    add(f"{name}.{tld}", "tld-swap")
        elif fz == "keyword":
            for dom in keyword_combos(name, suffix, keywords if keywords is not None else DEFAULT_KEYWORDS):
                add(dom, "keyword")
    return out
