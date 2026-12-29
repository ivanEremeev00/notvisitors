#!/usr/bin/env python3
"""Write examples/demo-caddy.jsonl, demo-sitemap.xml and demo-ranges.json.

All traffic is made up, with a fixed seed. Every address comes from the ranges reserved for documentation
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), so none of them belongs to anyone.
Run: python3 scripts/make_demo.py
"""

import json
import random
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "examples"
HOST = "demo.example"
START, DAYS = 1797811200, 9  # 2026-12-21 00:00 UTC
DAY = 86400
PAGES = ["/", "/pricing/", "/mcp/setup/", "/changelog/", "/about/"] + [
    f"/docs/{name}/"
    for name in [
        "quickstart",
        "install",
        "configuration",
        "authentication",
        "tools",
        "resources",
        "prompts",
        "errors",
        "rate-limits",
        "webhooks",
        "self-hosting",
        "docker",
        "caddy",
        "nginx",
        "systemd",
        "backups",
        "upgrading",
        "python",
        "typescript",
        "curl",
        "claude",
        "cursor",
        "chatgpt",
        "vscode",
        "troubleshooting",
        "faq",
        "security",
        "privacy",
        "telemetry",
        "roadmap",
        "contributing",
        "glossary",
        "limits",
        "billing",
        "teams",
        "audit-log",
    ]
]
ASSETS = ["/_astro/site.D3f1.css", "/_astro/app.B7k2.js", "/fonts/serif.woff2", "/img/hero.webp"]
CHROME = "Mozilla/5.0 ({}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36"
DESKTOPS = [
    CHROME.format(o, v)
    for o in ("Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7", "X11; Linux x86_64")
    for v in (158, 159)
] + [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
]
COMPAT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; {})"
GPTBOT = COMPAT.format("GPTBot/1.4; +https://openai.com/gptbot")
CLAUDEBOT = COMPAT.format("ClaudeBot/1.0; +claudebot@anthropic.com")
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
# name in the User-Agent, calls a day, addresses
PROBERS = [
    ("SentinelOracle/0.1 (+https://glimind.com/opt-out; liveness-only, never invokes tools)", 20, 1),
    ("mcpbeat/0.1 (+https://mcpbeat.com/bot/; liveness check)", 18, 1),
    ("contextdogbot/0.1 (+https://contextdog.com/bot)", 9, 1),
    ("alalanet-prober/1.0 (+https://alalanet.com/prober)", 7, 1),
    ("Glama/1.0 (+https://glama.ai/bot)", 6, 1),
    ("7Maps-bot/0.2 (+https://7it.co.il/7maps/bot/)", 1, 1),
    ("protogrid-probe/0.1 (+https://protogrid.dev/probe)", 3, 1),
    ("SealKeeperBot/1.0 (+https://sealkeeper.run/checks)", 2, 5),
    ("mcptry.com indexer (+https://mcptry.com/about)", 2, 1),
    ("AgentValCon-collector/1.0 (+https://agentconcierge.biz/)", 2, 1),
    ("EveryMCP-Probe/1.0 (+https://everymcp.ai/probe)", 1, 6),
    ("ProtocolProbe/1.0 (+https://protocolprobe.com)", 1, 1),
    ("SmitheryBot/1.0 (+https://smithery.ai)", 2, 2),
    ("AgentWebCensusBot/0.1 (+https://agents.datacensus.org/about/)", 1, 3),
    ("newcomer-mcp-check/0.1 (+https://newcomer.example/about)", 1, 2),
] + [(f"unlisted-directory-{i}-probe/1.0 (+https://directory-{i}.example/bot)", 1, 2) for i in range(1, 25)]


def main() -> None:
    rnd = random.Random(20261229)
    rows: list[dict] = []
    v4 = [f"{net}.{i}" for net in ("192.0.2", "198.51.100", "203.0.113") for i in range(1, 255)]
    rnd.shuffle(v4)
    fresh = iter(v4)

    def add(ts, ip, method, uri, status, size, ua, ctype="text/html; charset=utf-8", **headers):
        sent = {"User-Agent": [ua]} if ua else {}
        sent |= {k.replace("_", "-"): [v] for k, v in headers.items()}
        answer = {"Content-Type": [ctype]} if ctype else {}
        if ctype and ctype.startswith("text/") and status == 200:
            answer["Content-Encoding"] = ["gzip"]
        rows.append(
            {
                "level": "info",
                "ts": round(ts, 3),
                "logger": "http.log.access",
                "msg": "handled request",
                "request": {
                    "client_ip": ip,
                    "proto": "HTTP/2.0",
                    "method": method,
                    "host": HOST,
                    "uri": uri,
                    "headers": sent,
                },
                "duration": round(rnd.uniform(0.0004, 0.03), 5),
                "size": size,
                "status": status,
                "resp_headers": answer,
            }
        )

    size = {p: rnd.randint(6500, 14500) for p in PAGES}

    def page(ts, ip, path, ua, markdown=False, **headers):
        if markdown:
            add(
                ts,
                ip,
                "GET",
                path,
                200,
                size[path] // 5,
                ua,
                "text/markdown; charset=utf-8",
                Accept="text/markdown, text/html;q=0.8",
                **headers,
            )
        else:
            add(ts, ip, "GET", path, 200, size[path], ua, **headers)

    when = lambda: START + rnd.random() * DAYS * DAY  # noqa: E731

    def mcp(ts, ip, ua, steps=2):
        for i in range(steps):
            add(
                ts + i * 0.4,
                ip,
                "POST",
                "/mcp",
                202 if i == 1 else 200,
                0 if i == 1 else rnd.randint(300, 2400),
                ua,
                "application/json",
                Accept="application/json, text/event-stream",
            )

    # Probers: like clockwork.
    for ua, per_day, addresses in PROBERS:
        ips = [next(fresh) for _ in range(addresses)]
        if per_day == 1 and addresses > 1:  # each address drops by once or twice
            for ip in ips:
                for _ in range(rnd.randint(1, 2)):
                    mcp(when(), ip, ua, 2)
            continue
        gap = DAY / per_day
        for i in range(DAYS * per_day):
            mcp(START + i * gap + rnd.uniform(0, 40), ips[i % addresses], ua, 1)
    # MCP callers that do not say what they are, and a few real clients.
    for _ in range(26):
        mcp(
            when(),
            next(fresh),
            rnd.choice(["node", "", "python-httpx/0.28.1", "undici", "Go-http-client/2.0"]),
            rnd.choice([1, 1, 2, 3]),
        )
    for ua in ("node", "node", "python-httpx/0.28.1", "undici"):
        ip = next(fresh)
        for day in rnd.sample(range(DAYS), 3):
            mcp(START + day * DAY + rnd.randint(30000, 70000), ip, ua, 4)
    for ua in ("claude-code/2.1.319 (cli)", "Cursor/3.2.0 (linux x64)", "openai-mcp/1.0.0"):
        ip = next(fresh)
        for day in rnd.sample(range(DAYS), 4):
            mcp(START + day * DAY + rnd.randint(30000, 70000), ip, ua, 5)

    # Vendors, each from its own documentation prefix (see demo-ranges.json).
    def crawl(ua, net, share, markdown=0.0, rounds=1, addresses=3):
        for _ in range(rounds):
            for path in rnd.sample(PAGES, max(1, round(len(PAGES) * share))):
                page(when(), f"2001:db8:{net}:{rnd.randint(1, addresses)}::5", path, ua, rnd.random() < markdown)
        add(when(), f"2001:db8:{net}:1::5", "GET", "/robots.txt", 200, 220, ua, "text/plain")

    crawl(CLAUDEBOT, "10", 0.98, markdown=0.7, rounds=2)
    crawl(GPTBOT, "11", 0.76, rounds=2)
    crawl(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 (compatible; meta-externalagent/1.1; +https://developers.facebook.com/docs/sharing/webmasters/crawler)",
        "12",
        0.9,
        addresses=9,
    )
    crawl("Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", "13", 0.4)
    crawl("CCBot/2.0 (https://commoncrawl.org/faq/)", "14", 0.3)
    crawl(COMPAT.format("Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot"), "15", 0.2)
    crawl(COMPAT.format("OAI-SearchBot/1.3; +https://openai.com/searchbot"), "16", 0.45)
    crawl(GOOGLEBOT, "20", 0.55, rounds=2)
    crawl(COMPAT.format("bingbot/2.0; +http://www.bing.com/bingbot.htm"), "21", 0.35)
    crawl("Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", "22", 0.15)
    for ua, net in ((CLAUDEBOT, "10"), (COMPAT.format("OAI-SearchBot/1.3; +https://openai.com/searchbot"), "16")):
        for _ in range(4):
            add(when(), f"2001:db8:{net}:1::5", "GET", "/llms.txt", 200, 1900, ua, "text/plain; charset=utf-8")
        add(when(), f"2001:db8:{net}:1::5", "GET", "/.well-known/mcp.json", 200, 640, ua, "application/json")
    # Someone asked an assistant.
    asked = [
        "/docs/quickstart/",
        "/docs/quickstart/",
        "/docs/self-hosting/",
        "/docs/claude/",
        "/pricing/",
        "/docs/errors/",
        "/mcp/setup/",
    ]
    for ua, net, n in (
        (COMPAT.format("ChatGPT-User/1.0; +https://openai.com/bot"), "17", 27),
        (COMPAT.format("Claude-User/1.0; +Claude-User@anthropic.com"), "18", 15),
        ("Claude-User (claude-code/2.1.319; +https://support.anthropic.com/)", "3a", 9),
        (COMPAT.format("Perplexity-User/1.0; +https://perplexity.ai/perplexity-user"), "19", 8),
    ):
        for _ in range(n):
            page(when(), f"2001:db8:{net}:{rnd.randint(1, 5)}::9", rnd.choice(asked), ua, "claude-code" in ua)

    # People.
    sources = [
        "",
        "",
        "",
        "https://www.google.com/",
        "https://www.google.com/",
        "https://chatgpt.com/",
        "https://chatgpt.com/",
        "https://www.perplexity.ai/",
        "https://claude.ai/",
        "https://news.ycombinator.com/",
        "https://www.reddit.com/",
        "https://duckduckgo.com/",
        "https://www.bing.com/",
        "https://github.com/",
    ]
    for i in range(41):
        ip, ua, ts, source = (
            next(fresh),
            rnd.choice(DESKTOPS),
            START + rnd.randint(0, DAYS - 1) * DAY + rnd.randint(25000, 80000),
            rnd.choice(sources),
        )
        first = "/docs/quickstart/?utm_source=chatgpt.com" if i % 14 == 0 else None
        for step, path in enumerate(rnd.sample(PAGES[:20], rnd.randint(1, 5))):
            headers = {"Referer": source} if step == 0 and source else {"Referer": f"https://{HOST}/"} if step else {}
            if step == 0 and first:
                add(ts, ip, "GET", first, 200, size["/docs/quickstart/"], ua)
            else:
                page(ts, ip, path, ua, **headers)
            for asset in ASSETS if step == 0 else ASSETS[3:]:
                add(
                    ts + rnd.uniform(0.1, 0.9),
                    ip,
                    "GET",
                    asset,
                    200,
                    rnd.randint(9000, 60000),
                    ua,
                    {"css": "text/css", "js": "text/javascript"}.get(asset.rsplit(".", 1)[1], "image/webp"),
                    Referer=f"https://{HOST}{path}",
                )
            ts += rnd.randint(8, 200)

    # Claims to be a browser, but the version was never released, or it is years old.
    for ua in (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.5938.132 Safari/537.36",
        CHROME.format("X11; Linux x86_64", 91),
    ):
        for _ in range(9):
            page(when(), next(fresh), rnd.choice(PAGES), ua)
    # Link previews and everyday bots.
    for ua in (
        "TelegramBot (like TwitterBot)",
        "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    ):
        for _ in range(4):
            page(when(), next(fresh), rnd.choice(PAGES[:4]), ua)
    for ua, n in (
        ("Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", 40),
        ("Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)", 22),
        ("curl/8.18.0", 12),
        ("python-requests/2.34.2", 14),
    ):
        ip = next(fresh)
        for _ in range(n):
            page(when(), ip, rnd.choice(PAGES), ua)
    ip = next(fresh)
    for i in range(DAYS * 12):
        add(
            START + i * 7200 + 3,
            ip,
            "HEAD",
            "/",
            200,
            0,
            "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
        )
    # One address that tries on names, and one plain fake.
    ip = next(fresh)
    for ua in (
        GPTBOT,
        CLAUDEBOT,
        GOOGLEBOT,
        "CCBot/2.0 (https://commoncrawl.org/faq/)",
        "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
    ):
        for path in ("/", "/pricing/", "/robots.txt"):
            add(when(), ip, "GET", path, 200, 9000, ua, "text/plain" if path == "/robots.txt" else "text/html")
    ip = next(fresh)
    for path in ("/wp-login.php", "/.env", "/xmlrpc.php"):
        add(when(), ip, "GET", path, 404, 150, GOOGLEBOT)
    # Scanners.
    for _ in range(6):
        ip, ua, ts = (
            next(fresh),
            rnd.choice(["", "Mozilla/5.0", CHROME.format("Windows NT 10.0; Win64; x64", 159), "Mozilla/5.0 zgrab/0.x"]),
            when(),
        )
        for path in rnd.sample(
            [
                "/.env",
                "/.git/config",
                "/wp-login.php",
                "/phpmyadmin/",
                "/.aws/credentials",
                "/actuator/env",
                "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                "/backup.sql",
                "/.env.production",
                "/xmlrpc.php",
            ],
            7,
        ):
            ts += 0.3
            add(ts, ip, "GET", path, 404, 150, ua)

    rows.sort(key=lambda row: row["ts"])
    OUT.mkdir(exist_ok=True)
    (OUT / "demo-caddy.jsonl").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    urls = "".join(f"  <url><loc>https://{HOST}{p}</loc></url>\n" for p in PAGES)
    (OUT / "demo-sitemap.xml").write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n'
    )
    nets = {
        "anthropic": ["10", "18"],
        "openai-gptbot": ["11"],
        "perplexity-bot": ["13"],
        "ccbot": ["14"],
        "openai-searchbot": ["16"],
        "openai-chatgpt-user": ["17"],
        "perplexity-user": ["19"],
        "googlebot": ["20"],
        "bingbot": ["21"],
    }
    (OUT / "demo-ranges.json").write_text(
        json.dumps({k: [f"2001:db8:{n}::/48" for n in v] for k, v in nets.items()}, indent=1) + "\n"
    )
    print(len(rows), "lines")


if __name__ == "__main__":
    main()
