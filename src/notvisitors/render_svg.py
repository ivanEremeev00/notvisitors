"""The share card (1200x630) and the README badge."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from html import escape
from pathlib import Path
from typing import Any

from .text import count, plural, short

SERIF = "Newsreader, Georgia, 'Times New Roman', serif"
SANS = "Inter, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "'JetBrains Mono', ui-monospace, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
INK, MUTED, PAPER, RULE = "#1c1a17", "#6b645a", "#faf8f3", "#e3ded3"
LANES = [
    ("people", "People", "#571ef1"),
    ("ai", "AI agents", "#0f8a7a"),
    ("mcp", "MCP probers", "#c9701c"),
    ("rest", "Everything else", "#b5ada0"),
]


class RenderError(Exception):
    pass


def lanes(r: dict[str, Any]) -> list[tuple[str, str, int]]:
    by = {x["id"]: x["requests"] for x in r["categories"]}
    values = {"people": by["people"], "ai": by["live_ai"] + by["ai_crawler"], "mcp": by["mcp_prober"]}
    values["rest"] = r["totals"]["requests"] - sum(values.values())
    return [(label, color, values[key]) for key, label, color in LANES]


def _lines(text: str, limit: int) -> list[str]:
    lines = [""]
    for word in text.split():
        if len(lines[-1]) + len(word) + 1 > limit and lines[-1]:
            lines.append("")
        lines[-1] = f"{lines[-1]} {word}".strip()
    return lines


def _facts(r: dict[str, Any]) -> list[tuple[str, str]]:
    mcp = r["mcp"]
    if mcp["calls"] and mcp["probers"]["unique_ips"]:
        first = (count(mcp["probers"]["unique_ips"]), "addresses that only probe MCP")
    else:
        first = (f"{r['bandwidth']['bots_pct']:.0f}%", "of bandwidth went to bots")
    crawlers = [a for a in r["agents"] if a["category"] == "ai_crawler"]
    if r["sitemap"] and crawlers:
        best = max(crawlers, key=lambda a: a["sitemap_covered"] or 0)
        third = (f"{best['sitemap_pct']:.0f}%", f"of the sitemap read by {best['name']}")
    elif crawlers:
        best = max(crawlers, key=lambda a: a["pages"])
        third = (count(best["pages"]), f"pages read by {best['name']}")
    else:
        third = (count(r["scanners"]["unique_ips"]), "addresses scanning for holes")
    return [first, (count(r["live_ai"]["page_reads"]), "pages opened by AI assistants"), third]


def card(r: dict[str, Any]) -> str:
    title = _lines(r["headline"], 46)[:4]
    size, step = (54, 62) if len(title) <= 3 else (46, 54)
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img">',
        f"<title>{escape(r['headline'])}</title>",
        f'<rect width="1200" height="630" fill="{PAPER}"/>',
        f'<text x="72" y="82" font-family="{MONO}" font-size="22" fill="{INK}">notvisitors</text>',
    ]
    label = " · ".join(x for x in (r["site"][:40], f"{r['window']['days']:g} days" if r["window"]["days"] else "") if x)
    svg.append(
        f'<text x="1128" y="82" text-anchor="end" font-family="{SANS}" font-size="22" fill="{MUTED}">{escape(label)}</text>'
    )
    y = 168
    for line in title:
        svg.append(
            f'<text x="72" y="{y}" font-family="{SERIF}" font-size="{size}" letter-spacing="-0.8" fill="{INK}">{escape(line)}</text>'
        )
        y += step
    total, x, width = r["totals"]["requests"] or 1, 72.0, 1056
    parts = [p for p in lanes(r) if p[2]]
    room = width - 3 * (len(parts) - 1)
    widths = [max(4.0, room * value / total) for _, _, value in parts]
    scale = room / sum(widths) if widths else 1
    for (_, color, _), w in zip(parts, widths, strict=True):
        svg.append(f'<rect x="{x:.1f}" y="388" width="{w * scale:.1f}" height="18" rx="3" fill="{color}"/>')
        x += w * scale + 3
    x = 72
    for name, color, value in parts:
        text = f"{name} {short(value)}"
        svg.append(
            f'<circle cx="{x + 7}" cy="436" r="7" fill="{color}"/><text x="{x + 24}" y="443" font-family="{SANS}" font-size="21" fill="{INK}">{escape(text)}</text>'
        )
        x += 60 + round(len(text) * 11.2)
    svg.append(
        f'<text x="1128" y="443" text-anchor="end" font-family="{SANS}" font-size="21" fill="{MUTED}">{plural(r["totals"]["requests"], "request")}</text>'
    )
    svg.append(f'<path d="M72 478H1128" stroke="{RULE}" stroke-width="1.5"/>')
    for i, (value, text) in enumerate(_facts(r)):
        at = 72 + i * 360
        svg.append(f'<text x="{at}" y="540" font-family="{SERIF}" font-size="50" fill="{INK}">{escape(value)}</text>')
        svg.append(f'<text x="{at}" y="576" font-family="{SANS}" font-size="20" fill="{MUTED}">{escape(text)}</text>')
    svg.append("</svg>")
    return "\n".join(svg) + "\n"


def badge(r: dict[str, Any]) -> str:
    """Only a full week is called a week."""
    days = r["window"]["days"]
    value = (
        f"{short(r['live_ai']['last_7_days'])}/wk"
        if days >= 7
        else f"{short(r['live_ai']['page_reads'])} in {max(1, round(days))}d"
    )
    label = "AI assistant reads"
    left, right = 12 + round(len(label) * 6.3), 14 + round(len(value) * 7)
    width = left + right
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" aria-label="{label}: {value}">'
        f"<title>{label}: {value}, counted from server logs by notvisitors</title>"
        f'<clipPath id="r"><rect width="{width}" height="20" rx="3"/></clipPath><g clip-path="url(#r)">'
        f'<rect width="{left}" height="20" fill="#3a352e"/><rect x="{left}" width="{right}" height="20" fill="#571ef1"/></g>'
        f'<g fill="#fff" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{left / 2:g}" y="14" text-anchor="middle" textLength="{left - 12}">{label}</text>'
        f'<text x="{left + right / 2:g}" y="14" text-anchor="middle" textLength="{right - 14}">{value}</text></g></svg>\n'
    )


def write_png(svg: str, target: Path) -> None:
    """There is no rasteriser in the standard library, so borrow one that is installed."""
    chrome = next((c for c in ("google-chrome", "chromium", "chromium-browser", "chrome") if shutil.which(c)), None)
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "card.svg"
        source.write_text(svg, "utf-8")
        out = target.resolve()
        commands = []
        if shutil.which("rsvg-convert"):
            commands.append(["rsvg-convert", "-w", "1200", "-h", "630", "-o", str(out), str(source)])
        if shutil.which("resvg"):
            commands.append(["resvg", str(source), str(out)])
        if chrome:
            commands.append(
                [
                    chrome,
                    "--headless",
                    "--disable-gpu",
                    "--hide-scrollbars",
                    f"--user-data-dir={folder}/profile",
                    "--window-size=1200,630",
                    f"--screenshot={out}",
                    source.as_uri(),
                ]
            )
        for command in commands:
            try:
                subprocess.run(command, check=True, capture_output=True, timeout=60)
            except (OSError, subprocess.SubprocessError):
                continue
            if out.exists():
                return
    raise RenderError("PNG needs rsvg-convert, resvg or Chrome on this computer. Use a name ending in .svg instead.")
