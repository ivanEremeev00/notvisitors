"""Everything a report prints that came from a log goes through clean()."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import unquote

READ = 2000  # characters of a log text that are looked at; far more than is ever printed

# Four or more numbers with the same separator: 203.0.113.7, ec2-203-0-113-7, 203_0_113_7.
_IPV4 = re.compile(r"(?<!\d)\d{1,3}([.\-_])\d{1,3}(?:\1\d{1,3}){2,}(?!\d)")
_YEAR = re.compile(r"(?<!\d)(?:19|20)\d\d[.\-_]$")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]{2,}(?:(?:\.\d{1,3}){3})?")
# 2001-db8-1-2--77, the way nip.io, sslip.io and cloud hostnames write it. Public addresses start with 2 or 3.
_IPV6_DASHED = re.compile(r"(?<!\d)[23][0-9A-Fa-f]{3}(?:-[0-9A-Fa-f]{0,4}){2,7}")
_DATE = re.compile(r"(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?![0-9A-Fa-f])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+", re.I)


def _mask_ipv4(m: re.Match[str]) -> str:
    parts = [int(p) for p in m[0].split(m[1])]
    if _YEAR.search(m.string, max(0, m.start() - 6), m.start()):
        month, day, hour, minute = parts[:4]
        if 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60:
            return m[0]  # 2026-12-29-10-15-00
    name = "2" + m[1] if m[0].startswith("2" + m[1]) and m.string[: m.start()].endswith("ec") else ""  # ec2-203-0-113-7
    return name + "[ip]" if any(max(parts[i : i + 4]) < 256 for i in range(len(parts) - 3)) else m[0]


def _mask_ipv6(m: re.Match[str]) -> str:
    text = m[0]
    if text.count(":") < 2 or not (any(c.isdigit() for c in text) or len(text.replace(":", "")) >= 4):
        return text  # std::string
    return "[ip]"


def _mask_ipv6_dashed(m: re.Match[str]) -> str:
    text = m[0]
    if _DATE.match(text):
        return text
    groups = text.split("-")
    sizes = list(range(len(groups), 2, -1))
    if m.string[m.end() : m.end() + 1].isalpha() and groups[-1].isalpha():
        sizes.append(sizes.pop(0))  # the last group may be the 'b' of a following '-bot', so try without it first
    for size in sizes:
        found = "-".join(groups[:size])
        try:
            ipaddress.IPv6Address(found.replace("-", ":"))
        except ValueError:
            continue
        return "[ip]" + text[len(found) :]
    return text


def _decode(text: str) -> str:
    """Undo percent-encoding, also when it was applied more than once."""
    for _ in range(5):
        plain = unquote(text, errors="replace")
        if plain == text:
            break
        text = plain
    return text


def clean(text: str, limit: int = 120) -> str:
    """Remove addresses, e-mails, query strings and anything that could drive a terminal, then cut to length.

    It masks what it recognises. An address written as one number or in hex, for example, is not recognised.
    """
    if len(text) > READ:  # the cut may go through an address, so its last word goes too
        text = re.sub(r"[^\s/]{1,100}$", "", text[:READ])
    text = _decode(text)
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp", "Co") else c for c in text)
    text = text[:1] + text[1:].partition("?")[0]
    text = _EMAIL.sub("[email]", text)
    text = _IPV6_DASHED.sub(_mask_ipv6_dashed, text)
    text = _IPV6.sub(_mask_ipv6, text)
    text = _IPV4.sub(_mask_ipv4, text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def round_share(part: float, whole: float) -> float:
    return round(100 * part / whole, 1) if whole else 0.0


def count(n: float) -> str:
    return f"{n:,.0f}"


def plural(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def short(n: float) -> str:
    for size, unit in ((1e9, "B"), (1e6, "M"), (1e4, "K")):
        if n >= size:
            value = n / (1e3 if unit == "K" else size)
            return f"{value:.0f}{unit}" if value >= 100 or unit == "K" else f"{value:.1f}{unit}"
    return count(n)


def data_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit in ("B", "KB") or n >= 100 else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"
