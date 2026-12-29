"""One HTML file: no script, no font or image from anywhere else."""

from __future__ import annotations

from html import escape as e
from typing import Any

from .registry import CATEGORIES
from .render_svg import lanes
from .render_text import check_label
from .text import count, data_size, plural, short

CSS = """
:root{color-scheme:light;--bg:#faf8f3;--sunk:#f3f0e8;--rule:#e3ded3;--ink:#1c1a17;--muted:#57514a;--faint:#6b645a;--link:#4714d0;
--people:#571ef1;--ai:#0f8a7a;--mcp:#c9701c;--rest:#b5ada0;--good:#3a6531;--goodbg:#edf3ea;--bad:#9b3a32;--badbg:#f8ebe8;--warn:#84521a;--warnbg:#f8f0e2;--warnrule:#e5cfa9}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#171513;--sunk:#201d1a;--rule:#34302a;--ink:#f2eee6;--muted:#c2baae;--faint:#a39b8f;--link:#b9a3fb;
--people:#9374f5;--ai:#1f9e8c;--mcp:#c9772a;--rest:#6d655a;--good:#a3cf98;--goodbg:#222b1f;--bad:#eba59d;--badbg:#33211e;--warn:#e2b877;--warnbg:#2e2618;--warnrule:#4f3f22}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Inter,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-text-size-adjust:100%}
main{max-width:1080px;margin:0 auto;padding:28px 24px 72px}
.top{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;font-size:14px;color:var(--faint);border-bottom:1px solid var(--rule);padding-bottom:16px}
.top b,code,.mono{font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-weight:500}
.top b{color:var(--ink)}
h1,h2,.big{font-family:Newsreader,Georgia,"Times New Roman",serif;font-weight:400;letter-spacing:-.015em}
h1{font-size:clamp(32px,5vw,54px);line-height:1.08;margin:52px 0 40px;max-width:21em;text-wrap:balance}
h2{font-size:28px;line-height:1.2;margin:0 0 6px}
section{border-top:1px solid var(--rule);padding:36px 0 8px;margin-top:36px}
p{margin:0 0 16px;max-width:68ch;color:var(--muted)}
.stack{display:flex;gap:2px;height:20px;margin:0 0 14px}
.stack i{display:block;min-width:3px;border-radius:3px}
.legend{display:flex;flex-wrap:wrap;gap:6px 22px;font-size:14px;color:var(--muted);margin:0 0 16px;padding:0;list-style:none}
.legend i{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:8px}
.scroll{overflow-x:auto;margin:8px 0 20px}
table{border-collapse:collapse;width:100%;font-size:15px}
th{font-weight:500;font-size:13px;color:var(--faint);text-align:left;white-space:nowrap}
th,td{padding:9px 16px 9px 0;border-bottom:1px solid var(--rule);vertical-align:top}
th:last-child,td:last-child{padding-right:0}
.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td small{display:block;color:var(--faint);font-size:13px;line-height:1.4}
td.path{word-break:break-all;font-family:"JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.barcell{width:30%;min-width:120px}
.bar{display:block;height:12px;border-radius:0 4px 4px 0;margin-top:6px;min-width:2px}
.people{background:var(--people)}.ai{background:var(--ai)}.mcp{background:var(--mcp)}.rest{background:var(--rest)}
.pill{display:inline-block;font-size:12.5px;line-height:1.5;border-radius:99px;padding:1px 10px;white-space:nowrap;background:var(--sunk);color:var(--muted)}
.pill.good{background:var(--goodbg);color:var(--good)}.pill.bad{background:var(--badbg);color:var(--bad)}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:8px 48px}
.cols h3{font-size:15px;font-weight:600;margin:14px 0 4px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:20px 32px;margin:20px 0 24px}
.big{display:block;font-size:40px;line-height:1.1}
.facts span:last-child{font-size:14px;color:var(--muted)}
.note{background:var(--warnbg);border:1px solid var(--warnrule);color:var(--warn);border-radius:10px;padding:12px 16px;margin:0 0 12px;font-size:15px;max-width:none}
.time{width:100%;height:auto;display:block;margin:6px 0 4px}
.time text{font-size:12px;fill:var(--faint)}
.time .axis{stroke:var(--rule)}
.time g:hover{opacity:.75}
details{margin:8px 0 20px;font-size:15px}summary{cursor:pointer;color:var(--link)}
a{color:var(--link)}
footer{border-top:1px solid var(--rule);margin-top:48px;padding-top:20px;font-size:14px;color:var(--faint)}
footer p{color:inherit;max-width:none}
@media(max-width:640px){main{padding:20px 16px 48px}h1{margin:36px 0 28px}.barcell{display:none}.time{min-width:680px}}
"""
LANE = {"people": "people", "live_ai": "ai", "ai_crawler": "ai", "mcp_prober": "mcp"}


def _table(head: list[tuple[str, str]], rows: list[list[str]]) -> str:
    """head: (label, css class). Cells are HTML already."""
    top = "".join(f'<th class="{k}">{e(t)}</th>' for t, k in head)
    body = "".join(
        "<tr>" + "".join(f'<td class="{k}">{cell}</td>' for cell, (_, k) in zip(row, head, strict=True)) + "</tr>"
        for row in rows
    )
    return f'<div class="scroll"><table><thead><tr>{top}</tr></thead><tbody>{body}</tbody></table></div>'


def _pages(title: str, pages: list[dict[str, Any]], label: str = "Reads", key: str = "reads") -> str:
    if not pages:
        return ""
    return (
        f"<div><h3>{e(title)}</h3>"
        + _table([("Page", "path"), (label, "n")], [[e(p["path"]), count(p[key])] for p in pages])
        + "</div>"
    )


def _round_up(n: int) -> int:
    """The next number that halves into a clean tick."""
    step = 10 ** max(0, len(str(n)) - 2)
    return next(m * step for m in (2, 4, 6, 8, 10, 14, 20, 30, 40, 50, 60, 80, 100) if m * step >= n)


def _timeline(line: dict[str, Any]) -> str:
    buckets = line["buckets"]
    if len(buckets) < 2:
        return ""
    keys = [("people", "people"), ("ai", "ai"), ("mcp_probers", "mcp"), ("everything_else", "rest")]
    names = {"people": "People", "ai": "AI agents", "mcp_probers": "MCP probers", "everything_else": "Everything else"}
    top = _round_up(max(sum(b[k] for k, _ in keys) for b in buckets) or 1)
    left, width, height = 52, 1032, 200
    slot = (width - left) / len(buckets)
    thick = max(1.0, min(24.0, slot * 0.72))
    marks = [
        f'<line class="axis" x1="{left}" x2="{width}" y1="{10 + height * (1 - f):.0f}" y2="{10 + height * (1 - f):.0f}"/>'
        f'<text x="{left - 8}" y="{14 + height * (1 - f):.0f}" text-anchor="end">{short(top * f)}</text>'
        for f in (0, 0.5, 1)
    ]
    every = max(1, round(len(buckets) / 7))
    for i, b in enumerate(buckets):
        x, y = left + slot * i + (slot - thick) / 2, 10.0 + height
        when = b["start"][:10] if line["unit"] == "day" else b["start"][:13].replace("T", " ") + ":00"
        tip = f"{when} UTC\n" + "\n".join(f"{names[k]}: {count(b[k])}" for k, _ in keys)
        parts = []
        for k, css in keys:
            tall = height * b[k] / top
            if tall > 0:
                y -= tall
                parts.append(
                    f'<rect class="{css}" style="fill:var(--{css})" x="{x:.1f}" y="{y:.1f}" width="{thick:.1f}" height="{max(0.6, tall - (1.5 if tall > 4 else 0)):.1f}" rx="1.5"/>'
                )
        hit = f'<rect x="{left + slot * i:.1f}" y="10" width="{slot:.1f}" height="{height}" fill="transparent"/>'
        marks.append(f"<g><title>{e(tip)}</title>{hit}{''.join(parts)}</g>")
        if i % every == 0:
            marks.append(f'<text x="{x + thick / 2:.1f}" y="{height + 30}" text-anchor="middle">{when[5:]}</text>')
    return f'<div class="scroll"><svg class="time" viewBox="0 0 {width + 8} {height + 38}" role="img" aria-label="Requests over time">{"".join(marks)}</svg></div>'


def _mcp(r: dict[str, Any]) -> str:
    m = r["mcp"]
    if not m["calls"]:
        return ""
    un = m["unidentified"]
    rows = [
        (
            "Probers, by User-Agent",
            f"{plural(m['prober_names'], 'different directory or checker', 'different directories and checkers')}",
            m["probers"],
        ),
        ("Known AI clients", "Claude, ChatGPT, Cursor and other apps that name themselves", m["known_clients"]),
        (
            "Did not say",
            f"{plural(un['one_call_only'], 'address', 'addresses')} called once. {un['came_back_another_day']} came back on another day.",
            un,
        ),
        ("Other bots, scanners and fakes", "", m["other"]),
    ]
    table = _table(
        [("Who called", ""), ("Addresses", "n"), ("Calls", "n")],
        [[f"{e(a)}<small>{e(b)}</small>", count(g["unique_ips"]), count(g["calls"])] for a, b, g in rows if g["calls"]],
    )
    probers = (
        _table(
            [("Busiest probers", ""), ("Addresses", "n"), ("Calls", "n")],
            [[e(p["name"]), count(p["unique_ips"]), count(p["calls"])] for p in m["top_probers"][:10]],
        )
        if m["top_probers"]
        else ""
    )
    return (
        f"<section><h2>Your MCP endpoint</h2><p>{plural(m['calls'], 'call')} came from {plural(m['unique_ips'], 'address', 'addresses')}. "
        "A prober is known by its User-Agent: a name on the list, or one that says it is automated. Any address that did not say may be a user, a script or "
        "a whole office. It counts as having come back if it made three or more calls on two or more days.</p>"
        f'<div class="facts"><div><span class="big">{count(un["came_back_another_day"])}</span><span>of {count(un["unique_ips"])} addresses that did not say what they are came back on another day</span></div>'
        f'<div><span class="big">{count(m["probers"]["unique_ips"])}</span><span>addresses of probers</span></div>'
        f'<div><span class="big">{count(m["prober_names"])}</span><span>different probers</span></div></div>'
        f'<div class="cols"><div>{table}</div><div>{probers}</div></div></section>'
    )


def _agents(r: dict[str, Any]) -> str:
    rows, cover = [], r["sitemap"] is not None
    kinds = {"live_ai": "Live, someone asked", "search_engine": "Search engine"}
    for a in r["agents"]:
        if a["category"] not in ("live_ai", "ai_crawler", "search_engine"):
            continue
        mark, tint = check_label(a, r["checks"]["online"])
        light = ", ".join(
            f"{label} {count(a['reads'][k])}"
            for k, label in (("markdown", "Markdown"), ("llms_txt", "llms.txt"), ("manifest", "manifests"))
            if a["reads"][k]
        )
        kind = kinds.get(a["category"], "Crawler" + (f", {a['purpose']}" if a["purpose"] else ""))
        rows.append(
            [
                f"{e(a['name'])}<small>{e(a['operator'])} · {e(kind)}</small>",
                count(a["requests"]),
                count(a["pages"]),
                *(
                    [f"{a['sitemap_pct']:.0f}%<small>{a['sitemap_covered']} of {r['sitemap']['urls']}</small>"]
                    if cover
                    else []
                ),
                f'<span class="pill {"good" if tint == "good" else "bad" if tint == "bad" else ""}">{e(mark)}</span>'
                if mark
                else "",
                e(light) or "HTML only",
                e((a["last_seen"] or "")[:10]),
            ]
        )
    if not rows:
        return ""
    head = [
        ("Agent", ""),
        ("Requests", "n"),
        ("Pages", "n"),
        *([("Sitemap", "n")] if cover else []),
        ("Is it real?", ""),
        ("Light formats", ""),
        ("Last seen", ""),
    ]
    unread = ""
    if cover and r["sitemap"]["unread_by_ai"]:
        items = "".join(f"<li class=mono>{e(p)}</li>" for p in r["sitemap"]["unread_examples"])
        unread = f"<details><summary>{count(r['sitemap']['unread_by_ai'])} of {count(r['sitemap']['urls'])} sitemap pages were never read by an AI agent</summary><ul>{items}</ul></details>"
    return (
        "<section><h2>AI agents and search engines</h2><p>Live agents open a page because a person asked an assistant something. "
        f"It means the page was read during a chat, not that it was quoted in the answer.</p>{_table(head, rows)}{unread}</section>"
    )


def _people(r: dict[str, Any]) -> str:
    p = r["people"]
    refs = [
        (kind, x)
        for kind, label in (("AI assistant", "ai"), ("Search", "search"), ("Social", "social"), ("Other site", "other"))
        for x in p["referrals"][label]
    ]
    table = (
        "<div><h3>Where they came from</h3>"
        + _table(
            [("Source", ""), ("Visitors", "n")],
            [[f"{e(x['name'])}<small>{kind}</small>", count(x["visitors"])] for kind, x in refs[:12]],
        )
        + "</div>"
        if refs
        else ""
    )
    if not p["visitors"]:
        return "<section><h2>People</h2><p>No browser in this log loaded a page together with its files.</p></section>"
    return (
        f"<section><h2>People</h2><p>{plural(p['visitors'], 'visitor')} viewed {plural(p['page_views'], 'page')}. A visitor counts as a person after "
        "loading a page and at least one of its files with a browser version that exists and is not years old, and never asking for anything a scanner asks for. "
        "A good headless browser passes, while an outdated desktop browser does not. "
        "Read this as an estimate that can miss in both directions.</p>"
        f'<div class="cols">{table}{_pages("Pages people viewed", p["top_pages"], "Views")}</div></section>'
    )


def _cost(r: dict[str, Any]) -> str:
    b, f = r["bandwidth"], r["formats"]
    if not b["total"]:
        return ""
    facts = [
        (f"{b['bots_pct']:.0f}%", f"of bandwidth went to bots, {data_size(b['bots'])} of {data_size(b['total'])}"),
        (short(b["est_tokens_bots"]), "tokens of page text sent to bots, estimated"),
    ]
    if f["html"] + f["markdown"]:
        facts.append(
            (
                f"{f['markdown_share_pct']:.0f}%",
                f"of AI page reads used Markdown: {count(f['markdown'])} of {count(f['html'] + f['markdown'])}",
            )
        )
    if f["est_tokens_avoidable"]:
        facts.append(
            (
                short(f["est_tokens_avoidable"]),
                f"tokens saved if every AI read used Markdown: {count(f['avg_tokens_markdown'])} per page instead of {count(f['avg_tokens_html'])}",
            )
        )
    cells = "".join(f'<div><span class="big">{e(a)}</span><span>{e(t)}</span></div>' for a, t in facts)
    return (
        f'<section><h2>What the bots cost you</h2><div class="facts">{cells}</div>'
        "<p>Tokens are estimated at four bytes each. Compressed answers are counted at four times their size on the wire.</p></section>"
    )


def _threats(r: dict[str, Any]) -> str:
    fakes, s = r["checks"]["impostors"], r["scanners"]
    if not fakes and not s["top_targets"]:
        return ""
    left = (
        "<div><h3>Used a bot's name without being it</h3>"
        + _table(
            [("Claimed to be", ""), ("Addresses", "n"), ("Requests", "n")],
            [[e(i["claimed"]), count(i["unique_ips"]), count(i["requests"])] for i in fakes[:10]],
        )
        + "</div>"
        if fakes
        else ""
    )
    most = r["checks"]["most_names_from_one_address"]
    many = f" One address used the names of {most} different bots." if most > 2 else ""
    return (
        f"<section><h2>Impostors and scanners</h2><p>{plural(s['unique_ips'], 'address', 'addresses')} looked for ways in, with {plural(s['requests'], 'request')}.{many}</p>"
        f'<div class="cols">{left}{_pages("What scanners looked for", s["top_targets"], "Requests", "requests")}</div></section>'
    )


def render(r: dict[str, Any]) -> str:
    total, w = r["totals"]["requests"] or 1, r["window"]
    top = max((c["requests"] for c in r["categories"]), default=1) or 1
    css = dict(
        zip(("People", "AI agents", "MCP probers", "Everything else"), ("people", "ai", "mcp", "rest"), strict=True)
    )
    parts = [(name, css[name], n) for name, _, n in lanes(r) if n]
    stack = "".join(
        f'<i class="{k}" style="flex:{n / total:.5f}" title="{name}: {count(n)} requests"></i>' for name, k, n in parts
    )
    legend = "".join(f'<li><i class="{k}"></i>{name} {count(n)}</li>' for name, k, n in parts)
    rows = [
        [
            f"{e(c['label'])}<small>{e(CATEGORIES[c['id']][1])}</small>",
            f'<span class="bar {LANE.get(c["id"], "rest")}" style="width:{100 * c["requests"] / top:.1f}%"></span>',
            count(c["requests"]),
            f"{c['share_pct']:.1f}%",
            count(c["unique_ips"]),
            data_size(c["bytes"]),
        ]
        for c in r["categories"]
        if c["requests"]
    ]
    span = f"{w['start'][:10]} to {w['end'][:10]}" if w["start"] else "no timestamps"
    others = [a for a in r["agents"] if a["category"] in ("mcp_prober", "link_preview", "other_bot", "scanner")][:60]
    labels = {k: v[0] for k, v in CATEGORIES.items()}
    more = _table(
        [("Name", ""), ("Kind", ""), ("Addresses", "n"), ("Requests", "n")],
        [[e(a["name"]), labels[a["category"]], count(a["unique_ips"]), count(a["requests"])] for a in others],
    )
    title = f"{r['site'] or 'Server log'}: who reads this site"
    checks = (
        "DNS and the vendors' current ranges"
        if r["checks"]["online"]
        else f"address ranges the vendors published by {r['checks']['ranges_snapshot']}, offline"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>{e(title)}</title>
<style>{CSS}</style>
</head>
<body><main>
<div class="top"><b>notvisitors</b><span>{e(r["site"] or "web server log")} · {span} · {plural(r["totals"]["requests"], "request")}</span></div>
<h1>{e(r["headline"])}</h1>
{"".join(f'<p class="note">{e(n)}</p>' for n in r["notes"])}
<div class="stack">{stack}</div><ul class="legend">{legend}</ul>
{_timeline(r["timeline"])}
<section><h2>Who is in the log</h2>
{_table([("Group", ""), ("", "barcell"), ("Requests", "n"), ("Share", "n"), ("Addresses", "n"), ("Sent", "n")], rows)}</section>
{_mcp(r)}{_agents(r)}
{f'<section><h2>Opened by assistants during a chat</h2><div class="cols">{_pages("Pages", r["live_ai"]["top_pages"])}</div></section>' if r["live_ai"]["top_pages"] else ""}
{_people(r)}{_cost(r)}{_threats(r)}
<section><h2>Every other named client</h2><details><summary>Show {len(others)}</summary>{more}</details></section>
<footer><p>Made on this computer by notvisitors {e(r["tool"]["version"])} at {e(r["generated_at"])}. Visitor addresses are left out, and masked where one is recognised in a path or a name. Bot names were checked against {e(checks)}.</p>
<p><a href="https://github.com/ivanEremeev00/notvisitors" rel="noreferrer">notvisitors on GitHub</a> · built by Ivan Eremeev, <a href="https://tgharbor.fyi/" rel="noreferrer">TG Harbor</a></p></footer>
</main></body></html>
"""
