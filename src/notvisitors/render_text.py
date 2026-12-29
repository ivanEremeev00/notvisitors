"""The terminal dashboard."""

from __future__ import annotations

from typing import Any

from .text import count, data_size, plural, short

RESET = "\x1b[0m"
STYLES = {
    "bold": "1",
    "dim": "2",
    "people": "38;5;99",
    "ai": "38;5;36",
    "mcp": "38;5;172",
    "bad": "38;5;167",
    "good": "38;5;71",
    "grey": "38;5;245",
}
COLOR_OF = {
    "people": "people",
    "live_ai": "ai",
    "ai_crawler": "ai",
    "mcp_prober": "mcp",
    "mcp_client": "mcp",
    "impostor": "bad",
    "scanner": "bad",
}
BAR = 24


def bar(share: float, width: int = BAR) -> str:
    """Eighth blocks, so a small but real share is still visible."""
    eighths = max(1, round(share * width * 8)) if share > 0 else 0
    full, rest = divmod(min(eighths, width * 8), 8)
    return ("█" * full + ("▏▎▍▌▋▊▉"[rest - 1] if rest else "")).ljust(width)


class Paint:
    def __init__(self, on: bool) -> None:
        self.on = on

    def __call__(self, text: str, *styles: str) -> str:
        if not self.on or not styles:
            return text
        return f"\x1b[{';'.join(STYLES[s] for s in styles)}m{text}{RESET}"


def check_label(agent: dict[str, Any], online: bool) -> tuple[str, str]:
    check = agent["check"]
    total = sum(check.values())
    if not total:
        return "", ""
    if check.get("verified") == total:
        return "✓ verified", "good"
    if check.get("spoofed"):
        return "✗ fake", "bad"
    if check.get("verified"):
        return f"✓ {check['verified']} of {total} addresses", "good"
    if check.get("unlisted"):
        return "? outside published range", "grey"
    if check.get("unknown"):
        return ("? DNS did not answer" if online else "? needs --verify-dns"), "grey"
    return agent["note"] or "vendor publishes no check", "grey"


def reads_label(reads: dict[str, int]) -> str:
    names = {"markdown": ".md", "llms_txt": "llms.txt", "manifest": "manifest"}
    return " ".join(f"{label} {short(reads[key])}" for key, label in names.items() if reads[key])


def render(r: dict[str, Any], color: bool = True, width: int = 100) -> str:
    c = Paint(color)
    out: list[str] = []

    def head(title: str, note: str = "") -> None:
        out.extend(["", c(title, "bold") + (c("  " + note, "dim") if note else "")])

    window, totals = r["window"], r["totals"]
    span = (
        f"{window['start'][:10]} to {window['end'][:10]}, {window['days']:g} days"
        if window["start"]
        else "no timestamps"
    )
    out.append("")
    out.append(
        c("notvisitors", "bold")
        + c(f"  {r['site'] or 'web server log'} · {span} · {plural(totals['requests'], 'request')}", "dim")
    )
    out.append("")
    out.extend(c(line, "bold") for line in _wrap(r["headline"], width))

    head("Who is in the log", "requests, share, unique addresses")
    top = max((x["requests"] for x in r["categories"]), default=0) or 1
    for x in r["categories"]:
        if x["requests"]:
            tint = COLOR_OF.get(x["id"], "grey")
            out.append(
                f"  {x['label']:<23}{c(bar(x['requests'] / top), tint)} {count(x['requests']):>9} {x['share_pct']:>5.1f}% {count(x['unique_ips']):>8}"
            )

    mcp = r["mcp"]
    if mcp["calls"]:
        head(
            "Your MCP endpoint",
            f"{plural(mcp['calls'], 'call')} from {plural(mcp['unique_ips'], 'address', 'addresses')}",
        )
        rows = [
            ("Probers, by User-Agent", mcp["probers"], f"{mcp['prober_names']} different ones"),
            ("Known AI clients", mcp["known_clients"], "Claude, ChatGPT, Cursor and the like"),
            (
                "Did not say",
                mcp["unidentified"],
                f"{mcp['unidentified']['one_call_only']} called once, {mcp['unidentified']['came_back_another_day']} came back another day",
            ),
            ("Other bots, scanners, fakes", mcp["other"], ""),
        ]
        for label, group, note in rows:
            if group["calls"]:
                out.append(
                    f"  {label:<28}{count(group['unique_ips']):>6} addresses {count(group['calls']):>7} calls  {c(note, 'dim')}"
                )
        if mcp["top_probers"]:
            names = ", ".join(f"{p['name']} {count(p['calls'])}" for p in mcp["top_probers"][:6])
            out.extend("  " + c(line, "dim") for line in _wrap("Busiest probers: " + names, width - 2))

    ai = [a for a in r["agents"] if a["category"] in ("live_ai", "ai_crawler", "search_engine")]
    if ai:
        cover = r["sitemap"] is not None
        head("AI agents and search engines", "requests, different pages" + (", share of sitemap" if cover else ""))
        for a in ai[:16]:
            mark, tint = check_label(a, r["checks"]["online"])
            share = f"{a['sitemap_pct']:>6.1f}%" if cover else ""
            kind = {"live_ai": "live", "ai_crawler": a["purpose"] or "ai", "search_engine": "search"}[a["category"]]
            out.append(
                f"  {a['name']:<23}{c(kind.ljust(9), COLOR_OF.get(a['category'], 'grey'))}{count(a['requests']):>7} {count(a['pages']):>6}"
                f"{share}  {c(mark, tint) if tint else mark}{c('  ' + reads_label(a['reads']), 'dim') if reads_label(a['reads']) else ''}"
            )
        if len(ai) > 16:
            out.append(c(f"  and {len(ai) - 16} more (see --json)", "dim"))
    if r["live_ai"]["page_reads"]:
        pages = ", ".join(f"{p['path']} ({p['reads']})" for p in r["live_ai"]["top_pages"][:4])
        out.extend("  " + c(line, "dim") for line in _wrap("Opened by assistants during a chat: " + pages, width - 2))

    cover = r["sitemap"]
    if cover and cover["unread_by_ai"]:
        example = ", ".join(cover["unread_examples"][:4])
        out.extend(
            "  " + c(line, "dim")
            for line in _wrap(
                f"{cover['unread_by_ai']} of {cover['urls']} sitemap pages were never read by an AI agent: {example}",
                width - 2,
            )
        )

    if r["checks"]["impostors"]:
        most = r["checks"]["most_names_from_one_address"]
        head(
            "Impostors", "used a bot's name without being it" + (f"; one address used {most} names" if most > 2 else "")
        )
        for i in r["checks"]["impostors"][:8]:
            out.append(
                f"  {c('fake', 'bad')} {i['claimed']:<26}{count(i['requests']):>6} requests {count(i['unique_ips']):>5} {'address' if i['unique_ips'] == 1 else 'addresses'}"
            )

    people = r["people"]
    if people["visitors"]:
        head("People", f"{plural(people['visitors'], 'visitor')}, {plural(people['page_views'], 'page view')}")
        for key, label in (
            ("ai", "Sent by AI"),
            ("search", "Sent by search"),
            ("social", "Sent by social"),
            ("other", "Other sites"),
        ):
            if people["referrals"][key]:
                out.append(
                    f"  {label:<16}" + ", ".join(f"{x['name']} {x['visitors']}" for x in people["referrals"][key][:6])
                )

    f, band = r["formats"], r["bandwidth"]
    if band["total"]:
        head("What the bots cost you")
        out.append(
            f"  {data_size(band['bots'])} of {data_size(band['total'])} ({band['bots_pct']:.0f}%) went to bots, about {short(band['est_tokens_bots'])} tokens of text"
        )
        if f["html"] + f["markdown"]:
            line = f"  AI agents read {count(f['html'])} pages as HTML and {count(f['markdown'])} as Markdown"
            if f["est_tokens_avoidable"]:
                line += f"; Markdown everywhere would save about {short(f['est_tokens_avoidable'])} tokens"
            out.append(line)

    if r["notes"]:
        out.append("")
        for note in r["notes"]:
            lines = _wrap(note, width - 4)
            out.append(c("  ! ", "mcp") + lines[0])
            out.extend("    " + line for line in lines[1:])
    out.append("")
    return "\n".join(out)


def _wrap(text: str, width: int) -> list[str]:
    import textwrap

    return textwrap.wrap(text, max(40, width), break_long_words=True) or [""]
