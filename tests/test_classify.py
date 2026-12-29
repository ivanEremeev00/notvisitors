from __future__ import annotations

import pytest
from conftest import CHROME, CLAUDEBOT, GOOGLEBOT, GPTBOT, REAL, T0, agent, category, hit

from notvisitors.registry import CATEGORIES, Registry, RegistryError, implausible_browser

DAY = 86400


@pytest.mark.parametrize(
    ("ua", "name", "expected"),
    [
        # Live AI
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
            "ChatGPT-User",
            "live_ai",
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
            "Claude-User",
            "live_ai",
        ),
        ("Claude-User (claude-code/2.1.319; +https://support.anthropic.com/)", "Claude Code", "live_ai"),
        (
            "Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
            "Perplexity-User",
            "live_ai",
        ),
        ("Mozilla/5.0 (compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)", "MistralAI-User", "live_ai"),
        # AI crawlers
        (GPTBOT, "GPTBot", "ai_crawler"),
        (CLAUDEBOT, "ClaudeBot", "ai_crawler"),
        (
            "Mozilla/5.0 (Macintosh) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.3; +https://openai.com/searchbot",
            "OAI-SearchBot",
            "ai_crawler",
        ),
        (
            "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
            "PerplexityBot",
            "ai_crawler",
        ),
        (
            CHROME
            + " (compatible; meta-externalagent/1.1; +https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            "meta-externalagent",
            "ai_crawler",
        ),
        ("CCBot/2.0 (https://commoncrawl.org/faq/)", "CCBot", "ai_crawler"),
        (
            "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
            "Bytespider",
            "ai_crawler",
        ),
        (
            "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot) Chrome/119.0.6045.214 Safari/537.36",
            "Amazonbot",
            "ai_crawler",
        ),
        # Search
        (GOOGLEBOT, "Googlebot", "search_engine"),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
            "bingbot",
            "search_engine",
        ),
        ("Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", "YandexBot", "search_engine"),
        ("DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)", "DuckDuckBot", "search_engine"),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
            "Applebot",
            "search_engine",
        ),
        # MCP probers
        (
            "SentinelOracle/0.1 (+https://glimind.com/opt-out; liveness-only, never invokes tools)",
            "SentinelOracle",
            "mcp_prober",
        ),
        ("mcpbeat/0.1 (+https://mcpbeat.com/bot/; liveness check)", "mcpbeat", "mcp_prober"),
        ("7Maps-bot/0.2 (+https://7it.co.il/7maps/bot/)", "7Maps-bot", "mcp_prober"),
        ("alalanet-prober/1.0 (+https://alalanet.com/prober)", "alalanet-prober", "mcp_prober"),
        ("contextdogbot/0.1 (+https://contextdog.com/bot)", "contextdogbot", "mcp_prober"),
        ("Glama/1.0 (+https://glama.ai/bot)", "Glama", "mcp_prober"),
        ("ainet-probe/0.1", "ainet-probe", "mcp_prober"),
        ("AgentValCon-collector/1.0 (+https://agentconcierge.biz/)", "AgentValCon-collector", "mcp_prober"),
        ("mcptry.com indexer (+https://mcptry.com/about)", "mcptry", "mcp_prober"),
        ("protogrid-probe/0.1 (+https://protogrid.dev/probe)", "protogrid-probe", "mcp_prober"),
        ("SmitheryBot/1.0 (+https://smithery.ai)", "Smithery", "mcp_prober"),
        # Previews
        ("TelegramBot (like TwitterBot)", "TelegramBot", "link_preview"),
        (
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "facebookexternalhit",
            "link_preview",
        ),
        ("Twitterbot/1.0", "Twitterbot", "link_preview"),
        ("Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "Slackbot", "link_preview"),
        ("Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "Discordbot", "link_preview"),
        (
            "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
            "LinkedInBot",
            "link_preview",
        ),
        # Scanners by name
        ("Mozilla/5.0 zgrab/0.x", "zgrab", "scanner"),
        (
            "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))",
            "Nuclei",
            "scanner",
        ),
        ("masscan/1.3 (https://github.com/robertdavidgraham/masscan)", "masscan", "scanner"),
        # The rest
        ("Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "AhrefsBot", "other_bot"),
        ("curl/8.18.0", "curl", "other_bot"),
        ("python-requests/2.34.2", "python-requests", "other_bot"),
        ("", "(no User-Agent)", "other_bot"),
        ("SomethingNew/1.0 (+https://new.example/bot)", "SomethingNew", "other_bot"),
    ],
)
def test_every_category(analyze, ua, name, expected):
    report = analyze(hit("/", ua=ua))
    assert category(report, expected)["requests"] == 1
    assert agent(report, name)["category"] == expected


def test_registry_entries_match_themselves(registry):
    """An entry that a broader one above it swallows would never be used."""
    for a in registry.agents:
        for literal in a.ua:
            assert registry.identify(literal).name == a.name, (
                f"{literal!r} is taken by {registry.identify(literal).name}"
            )
    names = [a.name for a in registry.agents]
    assert len(names) == len(set(names))


def test_registry_ranges_exist(registry):
    from notvisitors.net import bundled_ranges

    assert {r for a in registry.agents for r in a.ranges} <= set(bundled_ranges()["sets"])


@pytest.mark.parametrize(
    "ua",
    [
        "Mozilla/5.0 (Linux; Android 13; CUBOT X70) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",  # a phone brand, not a bot
        CHROME,
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.7204.98 YaBrowser/25.8.1.98.00 SA/3 Safari/537.36",
        "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",  # last Chrome for Windows 7
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1",
    ],
)
def test_people(analyze, ua):
    report = analyze(hit("/", ua=ua), hit("/app.css", ua=ua))
    assert report["totals"]["people"] == 1


@pytest.mark.parametrize(
    "ua",
    [
        CHROME.replace("159.0.0.0", "117.0.5938.132"),
        CHROME.replace("159.0.0.0", "91.0.4472.124"),
        CHROME.replace("159.0.0.0", "124.0"),
        CHROME.replace("159.0.0.0", "125.0.6422.60") + " Edge/12.246",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/109.0",
    ],
)
def test_made_up_browsers(analyze, ua):
    assert implausible_browser(ua, T0)
    report = analyze(
        hit("/", ua=ua), hit("/app.css", ua=ua), hit("/", ip="203.0.113.6"), hit("/app.css", ip="203.0.113.6")
    )
    assert report["totals"]["people"] == 1
    assert category(report, "unconfirmed_browser")["requests"] == 2


def test_old_browsers_are_judged_by_the_date_of_the_log():
    old = CHROME.replace("159", "118")
    assert implausible_browser(old, T0)
    assert not implausible_browser(old, T0 - 3 * 365 * DAY)
    assert not implausible_browser(old, 0)


def test_browser_without_page_files_is_not_a_person(analyze):
    report = analyze(hit("/"), hit("/b"), hit("/", ip="203.0.113.6"), hit("/x.js", ip="203.0.113.6"))
    assert report["totals"]["people"] == 1
    assert category(report, "unconfirmed_browser")["unique_ips"] == 1


@pytest.mark.parametrize(
    "path",
    [
        "/.env",
        "/.git/config",
        "/a/../../etc/passwd",
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "/cgi-bin/luci",
        "/?x=${jndi:ldap://a}",
    ],
)
def test_one_attack_path_makes_a_scanner(analyze, path):
    report = analyze(hit("/"), hit("/a.css"), hit(path, status=404))
    assert category(report, "scanner")["requests"] == 3


def test_scanner_address_taints_its_other_browsers(analyze):
    other = CHROME.replace("Windows NT 10.0; Win64; x64", "X11; Linux x86_64")
    report = analyze(hit("/.env", status=404), hit("/", ua=other), hit("/a.css", ua=other))
    assert report["totals"]["people"] == 0


def test_missing_wordpress_pages(analyze):
    assert (
        category(analyze(hit("/wp-login.php", status=404), hit("/xmlrpc.php", status=404)), "scanner")["requests"] == 2
    )
    assert (
        category(analyze(hit("/wp-login.php", status=200), hit("/", status=200), hit("/s.css")), "people")["requests"]
        == 3
    )  # a WordPress owner logs in
    person = analyze(hit("/"), hit("/s.css"), hit("/old.php", status=404), hit("/older.php", status=404))
    assert person["totals"]["people"] == 1  # two dead links are not an attack


@pytest.mark.parametrize(
    "path",
    ["/.well-known/security.txt", "/environment/", "/docs/shell-scripting/", "/hudson-valley/", "/docs/.envrc-guide"],
)
def test_innocent_paths(analyze, path):
    assert analyze(hit("/"), hit("/s.css"), hit(path))["totals"]["people"] == 1


def test_mcp_callers(analyze):
    def call(ua, ip, n=1, day=0):
        return [hit("/mcp", ua=ua, ip=ip, method="POST", ts=T0 + day * DAY + i) for i in range(n)]

    report = analyze(
        *call("mcpbeat/0.1 (+https://mcpbeat.com/bot/)", "203.0.113.1", 10),
        *call("brand-new-check/1.0 (+https://new.example)", "203.0.113.2", 2),  # not on the list, but says what it is
        *call("node", "203.0.113.3", 1),
        *call("node", "203.0.113.4", 3),
        *call("node", "203.0.113.4", 2, day=2),
        *call("node", "203.0.113.1", 4),
        *call("node", "203.0.113.1", 4, day=3),  # the same address as a prober
        *call("claude-code/2.1.319 (cli)", "203.0.113.5", 3),
        *call("openai-mcp/1.0.0", "203.0.113.6", 3),
        *call(GOOGLEBOT, "203.0.113.7", 1),
    )
    mcp = report["mcp"]
    assert (mcp["calls"], mcp["unique_ips"]) == (33, 7)
    assert (mcp["probers"]["unique_ips"], mcp["prober_names"]) == (2, 2)
    assert mcp["known_clients"] == {"calls": 6, "unique_ips": 2}
    assert mcp["other"]["unique_ips"] == 1
    assert (
        mcp["unidentified"]["unique_ips"],
        mcp["unidentified"]["one_call_only"],
        mcp["unidentified"]["came_back_another_day"],
    ) == (2, 1, 1)
    assert sum(mcp[k]["unique_ips"] for k in ("probers", "known_clients", "unidentified", "other")) == mcp["unique_ips"]
    assert not agent(report, "brand-new-check")["listed"]


def test_mcp_path_option(analyze):
    h = hit("/api/tools", ua="node", method="POST")
    assert analyze(h)["mcp"]["calls"] == 0
    assert analyze(h, mcp_path="^/api/tools$")["mcp"]["calls"] == 1


def test_robots_only_names_are_always_fake(analyze):
    """Google-Extended and Applebot-Extended exist in robots.txt only. No real request carries them."""
    report = analyze(hit(ua="Mozilla/5.0 (compatible; Google-Extended/1.0)"), hit(ua="Applebot-Extended/1.0"))
    assert category(report, "impostor")["requests"] == 2


def test_one_address_with_names_of_several_vendors_is_an_impostor(analyze):
    fakes = [hit(ua=ua, ip="203.0.113.50") for ua in (GPTBOT, CLAUDEBOT, GOOGLEBOT)]
    report = analyze(*fakes, hit(ua=GPTBOT, ip=REAL["GPTBot"]))
    assert category(report, "impostor")["requests"] == 3
    assert report["checks"]["most_names_from_one_address"] == 3
    assert agent(report, "GPTBot")["requests"] in (1,)
    assert category(report, "ai_crawler")["requests"] == 1


def test_proxy_address_is_not_blamed(analyze):
    """Behind a misconfigured proxy every visitor shares one address."""
    report = analyze(
        *[hit(ua=ua, ip="172.18.0.1") for ua in (GPTBOT, CLAUDEBOT, GOOGLEBOT, CHROME)],
        hit("/.env", ip="172.18.0.1", ua="x", status=404),
    )
    assert category(report, "impostor")["requests"] == 0
    assert any("logging its proxy" in n for n in report["notes"])


def test_user_registry():
    r = Registry.load(
        [
            {"name": "OurMonitor", "category": "other_bot", "operator": "us", "ua": ["our-monitor/"]},
            {"name": "GPTBot", "category": "other_bot", "operator": "x", "ua": ["GPTBot"]},
        ]
    )
    assert r.identify("our-monitor/2").agent.operator == "us"
    assert r.identify(GPTBOT).agent.category == "other_bot"
    for bad in (
        {"name": "x"},
        "x",
        {"name": "x", "category": "people", "operator": "", "ua": ["abcd"]},
        {"name": "x", "category": "scanner", "operator": "", "ua": ["a"]},
        {"name": "x", "category": "scanner", "operator": "", "ua": ["abcd"], "typo": 1},
    ):
        with pytest.raises(RegistryError):
            Registry.load([bad])


def test_categories_add_up(analyze):
    report = analyze(hit(), hit(ua=GPTBOT), hit(ua="curl/8"), hit("/.env", ua="", ip="203.0.113.99"))
    assert [c["id"] for c in report["categories"]] == list(CATEGORIES)
    assert sum(c["requests"] for c in report["categories"]) == report["totals"]["requests"] == 4
    line = report["timeline"]["buckets"]
    assert sum(sum(v for k, v in b.items() if k != "start") for b in line) == 4
