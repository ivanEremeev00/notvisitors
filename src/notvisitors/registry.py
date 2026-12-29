"""The list of known agents (data/agents.json) and the rules that name a client by its User-Agent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

from .text import clean

LIVE_AI = "live_ai"
AI_CRAWLER = "ai_crawler"
SEARCH = "search_engine"
MCP_PROBER = "mcp_prober"
MCP_CLIENT = "mcp_client"
PREVIEW = "link_preview"
SCANNER = "scanner"
OTHER_BOT = "other_bot"
PEOPLE = "people"
UNCONFIRMED = "unconfirmed_browser"
IMPOSTOR = "impostor"

MAX_UA = 2048  # a visitor chooses the User-Agent, so its length must not cost time

# In report order.
CATEGORIES: dict[str, tuple[str, str]] = {
    PEOPLE: (
        "People",
        "Browsers with a plausible version that loaded a page and its files, and did nothing a scanner does",
    ),
    LIVE_AI: ("Live AI reads", "An assistant opened a page because someone was asking it something"),
    AI_CRAWLER: ("AI crawlers", "Collect pages for model training or for an AI search index"),
    SEARCH: ("Search engines", "Googlebot, bingbot and other classic crawlers"),
    MCP_PROBER: ("MCP probers", "Directories, uptime checks and graders that call MCP endpoints by themselves"),
    MCP_CLIENT: ("MCP callers", "Called an MCP endpoint and did not say they are automated"),
    PREVIEW: ("Link previews", "Chat and social apps that unfurl a link someone posted"),
    OTHER_BOT: ("Other bots and scripts", "SEO tools, monitors, feed readers, HTTP libraries"),
    UNCONFIRMED: (
        "Browser, unconfirmed",
        "Says it is a browser, but loaded no page with its files, or claims a made-up or years-old version",
    ),
    IMPOSTOR: ("Impostors", "Used the name of a bot they are not"),
    SCANNER: ("Scanners", "Looked for .env files, WordPress logins and other ways in"),
}


@dataclass(frozen=True, slots=True)
class Agent:
    name: str
    category: str
    operator: str
    ua: tuple[str, ...]
    url: str = ""
    purpose: str = ""
    ranges: tuple[str, ...] = ()
    rdns: tuple[str, ...] = ()
    ranges_incomplete: bool = False
    robots_token_only: bool = False
    note: str = ""
    listed: bool = True


class RegistryError(ValueError):
    pass


def _agent(entry: Any) -> Agent:
    try:
        known = {k: v for k, v in entry.items() if k != "example"}
        for key in ("ua", "ranges", "rdns"):
            if key in known:
                known[key] = tuple(known[key])
        agent = Agent(**known)
    except (TypeError, AttributeError) as error:
        raise RegistryError(f"bad registry entry {entry!r}: {error}") from None
    if agent.category not in CATEGORIES or agent.category in (PEOPLE, UNCONFIRMED, IMPOSTOR):
        raise RegistryError(f"{agent.name}: unknown category {agent.category!r}")
    if not agent.ua or not all(isinstance(u, str) and len(u) >= 4 for u in agent.ua):
        raise RegistryError(f"{agent.name}: 'ua' needs at least one literal of 4 or more characters")
    return agent


# A client that says it is automated, even though it is not on the list.
_DECLARED = re.compile(
    r"(?<!cu)bot\b|crawl|spider|slurp|scrap|prob(?:e|er|ing)\b|\bcheck|check(?:er)?\b|scan|monitor|uptime|"
    r"liveness|health|census|survey|director|catalog|registry|index(?:er)?\b|observator|validator|verif|inspector|"
    r"collector|archiv|research|preview|fetcher|feed|\+?https?://|\+?mailto:|headless|phantomjs|puppeteer|playwright|"
    r"selenium|[\w.+-]{1,64}@[\w-]{1,63}\.\w",
    re.I,
)
_LIBRARY = re.compile(
    r"^(?:python(?:-requests|-httpx2?|-urllib)?|aiohttp|curl|wget|go-http-client|java|okhttp|axios|node(?:-fetch)?|"
    r"undici|got|bun|deno|ruby|faraday|php|perl|libwww-perl|apache-httpclient|reqwest|hyper|dart|postmanruntime|"
    r"insomnia|httpie|ktor-client|rest-client|dalvik|cfnetwork|scrapy|guzzlehttp|typhoeus|winhttp|powershell)(?=[/\s]|$)",
    re.I,
)
_BROWSER = re.compile(r"^(?:Mozilla/5\.0 \(.*(?:Chrome|Firefox|Safari|Edg|OPR|CriOS|FxiOS)/\d|Opera/9)", re.I)
_COMPATIBLE = re.compile(r"compatible;\s*([^;/)\s][^;/)]*)")
_COUNTRY = re.compile(r"[a-z]{2,3}(?:\.[a-z]{2,3})?")
_PRODUCT = re.compile(r"[^\s/(;,]+")


_DESKTOP = re.compile(r"\((?:Windows NT|Macintosh|X11)")
_MAJOR = re.compile(r"(?:Chrome|Firefox)/(\d+)")
_PLAIN_CHROME = re.compile(r"\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/([\d.]+) Safari/537\.36$")
_CHROME_120 = 1701734400  # released 2023-12-05; Chrome and Firefox both add a version about every four weeks
_FOUR_WEEKS = 28 * 86400
TOO_OLD = 26  # about two years of releases


def implausible_browser(ua: str, now: float) -> bool:
    """A desktop browser that real people hardly run: a made-up version, or one two years behind at the time.

    Desktop Chrome has sent 'NNN.0.0.0' since version 101, so a full build number under a plain Chrome name comes from a
    list of User-Agents and not from Chrome. Windows 7 and 8 are left alone: their last browsers are old and real.
    """
    if not _DESKTOP.search(ua) or "Windows NT 6" in ua:
        return False
    plain = _PLAIN_CHROME.search(ua)
    if plain and int(plain[1].partition(".")[0]) > 101 and not plain[1].endswith(".0.0.0"):
        return True
    if "Edge/12." in ua and "Chrome/4" not in ua:
        return True
    major = _MAJOR.search(ua)
    return bool(major and now and int(major[1]) < 120 + (now - _CHROME_120) / _FOUR_WEEKS - TOO_OLD)


@dataclass(frozen=True, slots=True)
class Client:
    """What the User-Agent alone tells."""

    name: str
    agent: Agent | None = None
    declared: bool = False
    browser: bool = False


class Registry:
    def __init__(self, agents: list[Agent], rules: dict[str, Any]) -> None:
        self.agents = agents
        self.by_name = {a.name: a for a in agents}
        self._patterns = [
            (re.compile("|".join(r"(?<![A-Za-z0-9])" + re.escape(u) for u in a.ua), re.I), a) for a in agents
        ]
        self.hard_paths = re.compile("|".join(rules["attack_paths"]), re.I)
        self.soft_paths = re.compile("|".join(rules["suspicious_when_missing"]), re.I)
        self.referrers = [
            (kind, name, tuple(hosts)) for kind, group in rules["referrers"].items() for name, hosts in group.items()
        ]
        self.identify = lru_cache(maxsize=100_000)(self._identify)

    @classmethod
    def load(cls, extra: list[Any] | None = None) -> Registry:
        """`extra` entries (from --registry) come first, so they can override the bundled ones."""
        folder = resources.files(__package__).joinpath("data")
        bundled = json.loads(folder.joinpath("agents.json").read_text("utf-8"))["agents"]
        own = [_agent(e) for e in extra or []]
        names = {a.name for a in own}
        agents = own + [a for a in map(_agent, bundled) if a.name not in names]
        return cls(agents, json.loads(folder.joinpath("rules.json").read_text("utf-8")))

    def _identify(self, ua: str) -> Client:
        ua = ua[:MAX_UA]
        for pattern, agent in self._patterns:
            if pattern.search(ua):
                return Client(agent.name, agent)
        if not ua.strip():
            return Client("(no User-Agent)")
        library = _LIBRARY.match(ua)
        browser = bool(_BROWSER.match(ua))
        if _DECLARED.search(ua) or (browser and "compatible;" in ua):
            return Client(_short_name(ua), declared=True)
        return Client(library[0].lower() if library else ("Browser" if browser else _short_name(ua)), browser=browser)

    def referrer(self, host: str) -> tuple[str, str] | None:
        """('ai', 'ChatGPT') for a known referring site. 'google.' stands for google.com, google.de, google.co.uk..."""
        for kind, name, hosts in self.referrers:
            for known in hosts:
                if known.endswith("."):
                    rest = host.removeprefix("www.").removeprefix(known)
                    if rest != host.removeprefix("www.") and _COUNTRY.fullmatch(rest):
                        return kind, name
                elif host == known or host.endswith("." + known):
                    return kind, name
        return None


def _short_name(ua: str) -> str:
    """Masked before it is cut, so no part of an address is left at the end."""
    inside = _COMPATIBLE.search(ua)
    if inside:
        return clean(inside[1], 60)
    for product in _PRODUCT.findall(ua):
        if product.lower() not in ("mozilla", "applewebkit"):
            return clean(product, 60)
    return "Mozilla (bare)"
