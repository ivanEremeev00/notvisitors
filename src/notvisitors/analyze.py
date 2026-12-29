"""Group hits by visitor, decide what each visitor is, and build the report.

Privacy: an address is turned into a keyed hash as soon as a line is read, and the key is thrown away with the
process. Raw addresses stay in memory while the program runs (in lookup caches, and for visitors that use a checkable bot's
name, because checking the name needs the address). The report dictionary never contains either.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import __version__
from . import registry as reg
from .net import SPOOFED, UNKNOWN, UNLISTED, UNVERIFIABLE, VERIFIED, Verifier, address, is_proxy
from .parse import Hit
from .registry import Client, Registry
from .sitemap import Sitemap, page_key
from .text import clean, count, plural, round_share

HOUR = 3600
DAY = 86400
WEEK_HOURS = 7 * 24
BYTES_PER_TOKEN = 4
# What gzip or brotli usually does to HTML and Markdown. Only used to estimate tokens of compressed answers.
UNPACK = 4

HTML, MARKDOWN, LLMS, MANIFEST, ROBOTS, SITEMAP, ASSET, FEED, OTHER = (
    "html",
    "markdown",
    "llms_txt",
    "manifest",
    "robots_txt",
    "sitemap",
    "asset",
    "feed",
    "other",
)
TEXT_KINDS = {HTML, MARKDOWN, LLMS}

_ASSET = re.compile(
    r"\.(?:m?js|css|map|woff2?|ttf|otf|eot|png|jpe?g|gif|webp|avif|svg|ico|bmp|mp4|webm|mp3|wasm|webmanifest)$"
    r"|^/(?:_astro|_next/static|_nuxt|assets|static|fonts)/",
    re.I,
)
_MANIFEST = re.compile(
    r"^/\.well-known/(?:mcp|agent|ai-plugin|agents|oauth-protected-resource|openapi)|^/(?:openapi|swagger)\.(?:json|ya?ml)$"
    r"|/mcp/manifest\.json$|^/(?:agents|skill)\.md$",
    re.I,
)
_FEED = re.compile(r"(?:^|/)(?:feed|rss|atom)(?:\.xml|/)?$|\.(?:rss|atom)$", re.I)
_EXTENSION = re.compile(r"\.([A-Za-z0-9]{1,8})$")
DEFAULT_MCP_PATH = r"(?:^|/)(?:mcp|sse)/?$"


@lru_cache(maxsize=200_000)
def kind_of(path: str, ctype: str) -> str:
    """What a request was for. The Content-Type decides when the log has it, the path when it does not."""
    low = path.lower()
    if low == "/robots.txt":
        return ROBOTS
    if _MANIFEST.search(low) and "html" not in ctype:
        return MANIFEST
    if low.endswith(("/llms.txt", "/llms-full.txt")) and "html" not in ctype:
        return LLMS
    if "text/html" in ctype or "application/xhtml" in ctype:
        return HTML
    if "markdown" in ctype or low.endswith((".md", ".mdx")):
        return MARKDOWN
    if "sitemap" in low and low.endswith((".xml", ".xml.gz", ".txt")):
        return SITEMAP
    if _FEED.search(low):
        return FEED
    if _ASSET.search(low):
        return ASSET
    if ctype or low.startswith(("/api/", "/.well-known/")):
        return OTHER
    extension = _EXTENSION.search(low)
    return HTML if not extension or extension[1] in ("html", "htm", "php", "asp", "aspx", "jsp") else OTHER


@dataclass(slots=True)
class Visitor:
    """One address using one User-Agent."""

    who: bytes
    client: Client
    behind_proxy: bool = False
    raw_ip: str = ""
    requests: int = 0
    bytes: int = 0
    tokens: int = 0
    assets: int = 0
    pages: int = 0
    attacks: int = 0
    misses: int = 0
    mcp: int = 0
    accept_markdown: int = 0
    last: float = 0.0
    hours: Counter[int] = field(default_factory=Counter)
    mcp_days: set[int] = field(default_factory=set)
    kinds: Counter[str] = field(default_factory=Counter)
    kind_tokens: Counter[str] = field(default_factory=Counter)
    paths: Counter[tuple[str, str]] = field(default_factory=Counter)
    targets: Counter[str] = field(default_factory=Counter)
    referrals: Counter[tuple[str, str]] = field(default_factory=Counter)
    # Filled in when all lines are read:
    category: str = ""
    name: str = ""
    check: str = ""


class Analyzer:
    def __init__(
        self,
        registry: Registry,
        mcp_path: str = DEFAULT_MCP_PATH,
        exclude: list[str] | None = None,
        host: str = "",
        since: float | None = None,
    ) -> None:
        self.registry = registry
        self.mcp_path = re.compile(mcp_path, re.I)
        self.is_mcp = lru_cache(maxsize=100_000)(lambda path: bool(self.mcp_path.search(path)))
        self.is_attack = lru_cache(maxsize=100_000)(lambda path: bool(registry.hard_paths.search(path)))
        self.is_probe = lru_cache(maxsize=100_000)(lambda path: bool(registry.soft_paths.search(path)))
        self.exclude = [ipaddress.ip_network(item, strict=False) for item in exclude or []]
        self.host = host.lower()
        self.since = since
        self._key = os.urandom(16)
        self._who = lru_cache(maxsize=200_000)(self._hash)
        self._skip = lru_cache(maxsize=200_000)(self._excluded)
        self.visitors: dict[tuple[bytes, str], Visitor] = {}
        self.hosts: Counter[str] = Counter()
        self.requests = 0
        self.excluded = 0
        self.filtered = 0
        self.proxied = 0
        self.no_ua = 0
        self.first: float | None = None
        self.last: float | None = None

    def _hash(self, ip: str) -> bytes:
        found = address(ip)
        if found is None:
            text = ip
        elif found.version == 6:  # one household or server usually owns the whole /64
            text = str(int(found) >> 64) + "/64"
        else:
            text = str(found)
        return hashlib.blake2b(text.encode("utf-8", "replace"), key=self._key, digest_size=12).digest()

    def _excluded(self, ip: str) -> bool:
        found = address(ip)
        return found is not None and any(found in net for net in self.exclude if net.version == found.version)

    def add(self, hit: Hit) -> None:
        if (self.host and hit.host != self.host) or (self.since and (hit.ts or 0) < self.since):
            self.filtered += 1
            return
        if self.exclude and self._skip(hit.ip):
            self.excluded += 1
            return
        self.requests += 1
        self.hosts[hit.host] += 1
        client = self.registry.identify(hit.ua)
        who = self._who(hit.ip)
        visitor = self.visitors.get((who, hit.ua))
        if visitor is None:
            visitor = self.visitors[who, hit.ua] = Visitor(who, client, is_proxy(hit.ip))
            if client.agent and (client.agent.ranges or client.agent.rdns):
                visitor.raw_ip = hit.ip
        self.proxied += visitor.behind_proxy
        self.no_ua += not hit.ua
        if hit.ts:
            self.first = min(self.first or hit.ts, hit.ts)
            self.last = max(self.last or hit.ts, hit.ts)
            visitor.last = max(visitor.last, hit.ts)
            visitor.hours[int(hit.ts // HOUR)] += 1
        visitor.requests += 1
        visitor.bytes += hit.size
        self._behaviour(visitor, hit)

    def _behaviour(self, visitor: Visitor, hit: Hit) -> None:
        ok = 200 <= hit.status < 300 or hit.status == 304
        if hit.method == "POST" and self.is_mcp(hit.path):
            visitor.mcp += 1
            if hit.ts:
                visitor.mcp_days.add(int(hit.ts // DAY))
            return
        target = f"{hit.path}?{hit.query}" if hit.query else hit.path
        if not hit.method or self.is_attack(target):
            visitor.attacks += 1
            visitor.targets[hit.path if hit.method else "(not HTTP)"] += 1
        elif hit.status >= 400 and self.is_probe(hit.path):
            visitor.misses += 1
            visitor.targets[hit.path] += 1
        if "text/markdown" in hit.accept:
            visitor.accept_markdown += 1
        if not ok:
            return
        kind = kind_of(hit.path, hit.ctype)
        visitor.kinds[kind] += 1
        if kind == ASSET:
            visitor.assets += 1
        if kind in TEXT_KINDS:
            tokens = hit.size * (UNPACK if hit.compressed else 1) // BYTES_PER_TOKEN
            visitor.tokens += tokens
            visitor.kind_tokens[kind] += tokens
        if kind in (HTML, MARKDOWN, LLMS) and hit.method in ("GET", ""):
            visitor.pages += kind != LLMS
            visitor.paths[hit.host, hit.path] += 1
            if visitor.client.browser:
                self._referral(visitor, hit)

    def _referral(self, visitor: Visitor, hit: Hit) -> None:
        source = parse_qs(hit.query).get("utm_source", [""])[0].lower() if "utm_source" in hit.query else ""
        host = ""
        if hit.referer:
            try:
                host = (urlsplit(hit.referer).hostname or "").lower()
            except ValueError:
                host = ""
        for candidate in (host, source):  # ChatGPT adds utm_source=chatgpt.com, often without a Referer
            known = self.registry.referrer(candidate) if candidate else None
            if known:
                visitor.referrals[known] += 1
                return
        if host and host not in self.hosts and address(host) is None and "." in host:
            visitor.referrals["other", host] += 1

    # --- decisions -------------------------------------------------------------------------------

    def classify(self, verifier: Verifier) -> None:
        visitors = list(self.visitors.values())
        for v in visitors:
            v.name = v.client.name
        self._check_names(visitors, verifier)
        attackers = {v.who for v in visitors if self._attacks(v) and not v.behind_proxy}
        probing = {v.client.name for v in visitors if v.client.declared and v.mcp}
        # Tools that make up one User-Agent usually rotate through several, so the whole address is in doubt.
        invented = {
            v.who
            for (_, ua), v in self.visitors.items()
            if v.client.browser and not v.behind_proxy and reg.implausible_browser(ua, v.last)
        }
        for v in visitors:
            v.category = self._category(v, attackers, probing, invented)

    def _check_names(self, visitors: list[Visitor], verifier: Verifier) -> None:
        claims = {(v.client.name, v.raw_ip) for v in visitors if v.raw_ip and not v.behind_proxy}
        results = verifier.check_all(claims, self.registry.by_name)
        operators: defaultdict[bytes, set[str]] = defaultdict(set)
        genuine: set[bytes] = set()
        for v in visitors:
            agent = v.client.agent
            if not agent or agent.category not in (reg.LIVE_AI, reg.AI_CRAWLER, reg.SEARCH):
                continue
            if agent.robots_token_only:
                v.check = SPOOFED
                continue
            v.check = UNVERIFIABLE
            if v.raw_ip and not v.behind_proxy:
                v.check = results[agent.name, v.raw_ip]
            if v.check == VERIFIED:
                genuine.add(v.who)
            operators[v.who].add(agent.operator)
        for v in visitors:
            if not v.check or v.check == VERIFIED or v.behind_proxy or v.who in genuine:
                continue
            # No company sends its crawler from another company's crawler address.
            if len(operators[v.who]) > 1 or (v.check == UNLISTED and self._attacks(v)):
                v.check = SPOOFED

    @staticmethod
    def _attacks(v: Visitor) -> bool:
        return v.attacks > 0 or v.misses >= (5 if v.assets else 2)

    def _category(self, v: Visitor, attackers: set[bytes], probing: set[str], invented: set[bytes]) -> str:
        agent = v.client.agent
        if v.check == SPOOFED:
            return reg.IMPOSTOR
        if agent:
            return agent.category
        if v.who in attackers or self._attacks(v):
            return reg.SCANNER
        if v.client.declared:
            return reg.MCP_PROBER if v.client.name in probing else reg.OTHER_BOT
        if v.mcp:
            return reg.MCP_CLIENT
        if v.client.browser:
            return reg.PEOPLE if v.pages and v.assets and v.who not in invented else reg.UNCONFIRMED
        return reg.OTHER_BOT

    # --- report ----------------------------------------------------------------------------------

    def report(
        self,
        verifier: Verifier,
        sitemap: Sitemap | None = None,
        site: str = "",
        source: dict[str, Any] | None = None,
        generated: datetime | None = None,
    ) -> dict[str, Any]:
        self.classify(verifier)
        visitors = list(self.visitors.values())
        by_category: defaultdict[str, list[Visitor]] = defaultdict(list)
        for v in visitors:
            by_category[v.category].append(v)
        self._end_hour = int((self.last or 0) // HOUR)
        site = site or next((h for h, _ in self.hosts.most_common() if h and address(h) is None), "")
        window = self._window()
        report: dict[str, Any] = {
            "schema_version": 1,
            "tool": {"name": "notvisitors", "version": __version__},
            "generated_at": (generated or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "site": clean(site),
            "window": window,
            "input": {**(source or {}), "excluded": self.excluded, "filtered": self.filtered},
            "totals": {
                "requests": self.requests,
                "unique_ips": _ips(visitors),
                "people": _ips(by_category[reg.PEOPLE]),
                "bytes": sum(v.bytes for v in visitors),
            },
            "categories": self._categories(by_category),
            "agents": self._agents(visitors, sitemap),
            "live_ai": self._live(by_category[reg.LIVE_AI]),
            "people": self._people(by_category[reg.PEOPLE]),
            "mcp": self._mcp(visitors),
            "checks": self._checks(visitors, verifier),
            "sitemap": self._coverage(visitors, sitemap),
            "formats": self._formats(by_category),
            "bandwidth": self._bandwidth(by_category),
            "scanners": self._scanners(by_category),
            "timeline": self._timeline(visitors),
        }
        report["headline"] = _headline(report)
        report["notes"] = self._notes(report, verifier)
        return report

    def _window(self) -> dict[str, Any]:
        if self.first is None or self.last is None:
            return {"start": None, "end": None, "days": 0}
        return {"start": _iso(self.first), "end": _iso(self.last), "days": round((self.last - self.first) / DAY, 1)}

    def _last_week(self, visitors: list[Visitor]) -> int:
        return sum(n for v in visitors for hour, n in v.hours.items() if hour > self._end_hour - WEEK_HOURS)

    def _categories(self, groups: dict[str, list[Visitor]]) -> list[dict[str, Any]]:
        total = self.requests or 1
        out = []
        for key, (label, about) in reg.CATEGORIES.items():
            members = groups.get(key, [])
            requests = sum(v.requests for v in members)
            out.append(
                {
                    "id": key,
                    "label": label,
                    "about": about,
                    "requests": requests,
                    "unique_ips": _ips(members),
                    "share_pct": round_share(requests, total),
                    "bytes": sum(v.bytes for v in members),
                    "est_tokens": sum(v.tokens for v in members),
                }
            )
        return out

    def _agents(self, visitors: list[Visitor], sitemap: Sitemap | None) -> list[dict[str, Any]]:
        groups: defaultdict[tuple[str, str], list[Visitor]] = defaultdict(list)
        for v in visitors:
            if v.category not in (reg.PEOPLE, reg.UNCONFIRMED):
                groups[v.category, v.name].append(v)
        out = []
        for (category, name), members in groups.items():
            agent = members[0].client.agent
            paths: Counter[tuple[str, str]] = Counter()
            kinds: Counter[str] = Counter()
            for v in members:
                paths.update(v.paths)
                kinds.update(v.kinds)
            covered = sitemap.covered(paths) if sitemap else None
            out.append(
                {
                    "name": clean(name),
                    "category": category,
                    "operator": clean(agent.operator) if agent else "",
                    "purpose": agent.purpose if agent else "",
                    "url": agent.url if agent else "",
                    "note": agent.note if agent else "",
                    "listed": agent is not None,
                    "requests": sum(v.requests for v in members),
                    "unique_ips": _ips(members),
                    "pages": len({page_key(p) for _, p in paths if not p.endswith((".txt", ".TXT"))}),
                    "bytes": sum(v.bytes for v in members),
                    "est_tokens": sum(v.tokens for v in members),
                    "last_seen": _iso(max(v.last for v in members)) if any(v.last for v in members) else None,
                    "check": dict(Counter(v.check for v in members if v.check)),
                    "reads": {k: kinds[k] for k in (HTML, MARKDOWN, LLMS, MANIFEST, ROBOTS)},
                    "asked_for_markdown": sum(v.accept_markdown for v in members),
                    "mcp_calls": sum(v.mcp for v in members),
                    "sitemap_covered": len(covered) if covered is not None else None,
                    "sitemap_pct": round_share(len(covered), len(sitemap.urls))
                    if sitemap and covered is not None
                    else None,
                    "top_pages": _top_pages(paths, 5),
                }
            )
        return sorted(out, key=lambda a: (-a["requests"], a["name"]))

    def _live(self, members: list[Visitor]) -> dict[str, Any]:
        """Page reads only: Claude Code or a connector calling an MCP endpoint is counted under `mcp`."""
        readers = [v for v in members if v.paths]
        paths: Counter[tuple[str, str]] = Counter()
        by_agent: Counter[str] = Counter()
        for v in readers:
            paths.update(v.paths)
            by_agent[v.name] += sum(v.paths.values())
        week = 0
        for v in readers:  # hours count requests, so scale to page reads
            share = sum(v.paths.values()) / v.requests
            week += sum(n for h, n in v.hours.items() if h > self._end_hour - WEEK_HOURS) * share
        return {
            "page_reads": sum(by_agent.values()),
            "last_7_days": round(week),
            "unique_ips": _ips(readers),
            "by_agent": [{"name": n, "page_reads": c} for n, c in by_agent.most_common()],
            "top_pages": _top_pages(paths, 10),
        }

    def _people(self, members: list[Visitor]) -> dict[str, Any]:
        paths: Counter[tuple[str, str]] = Counter()
        referrals: defaultdict[str, Counter[str]] = defaultdict(Counter)
        for v in members:
            paths.update(v.paths)
            for kind, name in v.referrals:  # visitors, not requests
                referrals[kind][name] += 1
        return {
            "visitors": _ips(members),
            "page_views": sum(paths.values()),
            "referrals": {
                kind: [{"name": clean(n), "visitors": c} for n, c in referrals[kind].most_common(10)]
                for kind in ("ai", "search", "social", "other")
            },
            "top_pages": _top_pages(paths, 10),
        }

    def _mcp(self, visitors: list[Visitor]) -> dict[str, Any]:
        callers = [v for v in visitors if v.mcp]
        groups: defaultdict[str, list[Visitor]] = defaultdict(list)
        for v in callers:
            agent = v.client.agent
            if v.category == reg.MCP_PROBER:
                groups["probers"].append(v)
            elif v.category in (reg.LIVE_AI, reg.MCP_CLIENT) and agent:
                groups["known_clients"].append(v)
            elif v.category == reg.MCP_CLIENT:
                groups["unidentified"].append(v)
            else:
                groups["other"].append(v)
        probing = {v.who for v in groups["probers"]}
        # One address can use several User-Agents. It counts once, in the first group that fits.
        claimed: set[bytes] = set()
        out: dict[str, Any] = {"calls": sum(v.mcp for v in callers), "unique_ips": _ips(callers)}
        for key in ("known_clients", "probers", "other", "unidentified"):
            mine = {v.who for v in groups[key]} - claimed
            claimed |= mine
            out[key] = {"calls": sum(v.mcp for v in groups[key]), "unique_ips": len(mine)}
        days: defaultdict[bytes, set[int]] = defaultdict(set)
        calls: Counter[bytes] = Counter()
        for v in groups["unidentified"]:
            if v.who not in probing:
                days[v.who] |= v.mcp_days
                calls[v.who] += v.mcp
        # A session is at least initialize + initialized + one more message.
        out["unidentified"]["one_call_only"] = sum(1 for who in calls if calls[who] == 1)
        out["unidentified"]["came_back_another_day"] = sum(
            1 for who in calls if calls[who] >= 3 and len(days[who]) >= 2
        )
        names: defaultdict[str, list[Visitor]] = defaultdict(list)
        for v in groups["probers"]:
            names[v.name].append(v)
        top = [{"name": clean(n), "calls": sum(v.mcp for v in m), "unique_ips": _ips(m)} for n, m in names.items()]
        out["prober_names"] = len(top)
        out["top_probers"] = sorted(top, key=lambda p: (-p["calls"], p["name"]))[:15]
        libraries: Counter[str] = Counter()
        for v in groups["unidentified"]:
            libraries[v.name] += v.mcp
        out["unidentified_names"] = [{"name": clean(n), "calls": c} for n, c in libraries.most_common(10)]
        return out

    def _checks(self, visitors: list[Visitor], verifier: Verifier) -> dict[str, Any]:
        outcome: Counter[str] = Counter()
        fakes: defaultdict[str, list[Visitor]] = defaultdict(list)
        for v in visitors:
            if v.check:
                outcome[v.check] += v.requests
                if v.check == SPOOFED:
                    fakes[v.name].append(v)
        names: defaultdict[bytes, set[str]] = defaultdict(set)
        for name, members in fakes.items():
            for v in members:
                names[v.who].add(name)
        return {
            "most_names_from_one_address": max(map(len, names.values()), default=0),
            "online": verifier.online,
            "ranges_snapshot": verifier.snapshot,
            "requests": {k: outcome[k] for k in (VERIFIED, SPOOFED, UNLISTED, UNKNOWN, UNVERIFIABLE)},
            "impostors": sorted(
                (
                    {"claimed": clean(n), "requests": sum(v.requests for v in m), "unique_ips": _ips(m)}
                    for n, m in fakes.items()
                ),
                key=lambda i: (-i["requests"], i["claimed"]),
            ),
        }

    def _coverage(self, visitors: list[Visitor], sitemap: Sitemap | None) -> dict[str, Any] | None:
        if not sitemap:
            return None
        by_agent: defaultdict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
        ai: set[tuple[str, str]] = set()
        for v in visitors:
            if v.category in (reg.LIVE_AI, reg.AI_CRAWLER, reg.SEARCH):
                by_agent[v.category, v.name].update(v.paths)
                if v.category != reg.SEARCH:
                    ai.update(v.paths)
        rows = []
        for (category, name), paths in by_agent.items():
            covered = len(sitemap.covered(paths))
            rows.append(
                {"name": name, "category": category, "covered": covered, "pct": round_share(covered, len(sitemap.urls))}
            )
        unread = sorted(sitemap.urls - sitemap.covered(ai))
        return {
            "source": clean(sitemap.label),
            "urls": len(sitemap.urls),
            "by_agent": sorted(rows, key=lambda r: (-r["covered"], r["name"])),
            "unread_by_ai": len(unread),
            "unread_examples": [clean(path) for _, path in unread[:10]],
        }

    def _formats(self, groups: dict[str, list[Visitor]]) -> dict[str, Any]:
        """Do AI agents take the light version of a page or the heavy one?"""
        kinds: Counter[str] = Counter()
        tokens: Counter[str] = Counter()
        asked = 0
        for v in groups[reg.LIVE_AI] + groups[reg.AI_CRAWLER]:
            kinds.update(v.kinds)
            tokens.update(v.kind_tokens)
            asked += v.accept_markdown
        html = tokens[HTML] / kinds[HTML] if kinds[HTML] else 0
        markdown = tokens[MARKDOWN] / kinds[MARKDOWN] if kinds[MARKDOWN] else 0
        reads = kinds[HTML] + kinds[MARKDOWN]
        return {
            **{k: kinds[k] for k in (HTML, MARKDOWN, LLMS, MANIFEST, ROBOTS)},
            "asked_for_markdown": asked,
            "markdown_share_pct": round_share(kinds[MARKDOWN], reads),
            "est_tokens_html": tokens[HTML],
            "est_tokens_markdown": tokens[MARKDOWN],
            "avg_tokens_html": round(html),
            "avg_tokens_markdown": round(markdown),
            "est_tokens_avoidable": round((html - markdown) * kinds[HTML]) if 0 < markdown < html else None,
        }

    def _bandwidth(self, groups: dict[str, list[Visitor]]) -> dict[str, Any]:
        people = sum(v.bytes for v in groups[reg.PEOPLE])
        maybe = sum(v.bytes for v in groups[reg.UNCONFIRMED])
        total = sum(v.bytes for members in groups.values() for v in members)
        bots = total - people - maybe
        return {
            "total": total,
            "people": people,
            "unconfirmed": maybe,
            "bots": bots,
            "bots_pct": round_share(bots, total),
            "est_tokens_bots": sum(
                v.tokens for k, m in groups.items() if k not in (reg.PEOPLE, reg.UNCONFIRMED) for v in m
            ),
        }

    def _scanners(self, groups: dict[str, list[Visitor]]) -> dict[str, Any]:
        targets: Counter[str] = Counter()
        for members in groups.values():
            for v in members:
                targets.update(v.targets)
        return {
            "unique_ips": _ips(groups[reg.SCANNER]),
            "requests": sum(v.requests for v in groups[reg.SCANNER]),
            "top_targets": [{"path": clean(p), "requests": n} for p, n in targets.most_common(8)],
        }

    def _timeline(self, visitors: list[Visitor]) -> dict[str, Any]:
        lane = {reg.PEOPLE: "people", reg.LIVE_AI: "ai", reg.AI_CRAWLER: "ai", reg.MCP_PROBER: "mcp_probers"}
        if self.first is None or self.last is None:
            return {"unit": "day", "buckets": []}
        size = 1 if self.last - self.first < 2 * DAY else 24
        first, last = int(self.first // HOUR) // size, int(self.last // HOUR) // size
        if last - first > 400:  # keep the newest 400 days
            first = last - 400
        rows = {b: {"people": 0, "ai": 0, "mcp_probers": 0, "everything_else": 0} for b in range(first, last + 1)}
        for v in visitors:
            key = lane.get(v.category, "everything_else")
            for hour, n in v.hours.items():
                if hour // size in rows:
                    rows[hour // size][key] += n
        return {
            "unit": "hour" if size == 1 else "day",
            "buckets": [{"start": _iso(b * size * HOUR), **row} for b, row in rows.items()],
        }

    def _notes(self, report: dict[str, Any], verifier: Verifier) -> list[str]:
        notes = [*verifier.warnings]
        if self.requests and self.proxied / self.requests > 0.5:
            notes.append(
                "Most requests come from private or Cloudflare addresses, so the server is logging its proxy and not the "
                "visitor. Unique-address counts and bot checks are not reliable until the log records the real client address."
            )
        if self.requests and self.no_ua / self.requests > 0.9:
            notes.append(
                "Almost no line has a User-Agent. Use the combined log format; the common format leaves it out."
            )
        if not any(v.assets for v in self.visitors.values()) and any(
            v.client.browser and v.pages for v in self.visitors.values()
        ):
            notes.append(
                "Browsers loaded pages but no page files (CSS, JS, images, fonts). If a CDN serves those or they are not "
                "logged, people end up under 'Browser, unconfirmed'."
            )
        if report["checks"]["requests"][UNLISTED] and not verifier.online:
            notes.append(
                f"{count(report['checks']['requests'][UNLISTED])} requests use a bot's name from an address outside the ranges its "
                f"vendor published by {verifier.snapshot}. Run with --verify-dns to settle whether they are fake."
            )
        if report["mcp"]["calls"] and report["window"]["days"] < 2:
            notes.append("The log covers less than two days, so 'came back another day' says little yet.")
        return notes


def _ips(visitors: list[Visitor]) -> int:
    return len({v.who for v in visitors})


def _iso(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError, OSError):
        return "unknown"


def _top_pages(paths: Counter[tuple[str, str]], limit: int) -> list[dict[str, Any]]:
    merged: Counter[str] = Counter()
    for (_, path), n in paths.items():
        merged[clean(path)] += n
    return [{"path": p, "reads": n} for p, n in sorted(merged.items(), key=lambda i: (-i[1], i[0]))[:limit]]


def _headline(report: dict[str, Any]) -> str:
    mcp, totals = report["mcp"], report["totals"]
    if mcp["unique_ips"] >= 5 and mcp["probers"]["unique_ips"] * 2 > mcp["unique_ips"]:
        return (
            f"{plural(mcp['unique_ips'], 'address', 'addresses')} called your MCP server. "
            f"{count(mcp['probers']['unique_ips'])} of them are bots.{_unidentified(mcp['unidentified'])}"
        )
    return (
        f"{plural(totals['unique_ips'], 'address', 'addresses')} made {plural(totals['requests'], 'request')}. "
        f"{count(totals['people'])} of them {'looks like a person' if totals['people'] == 1 else 'look like people'}."
    )


def _unidentified(group: dict[str, Any]) -> str:
    """Neither number is a count of users: one address can be an office, and a user can come for one day only."""
    if not group["unique_ips"]:
        return ""
    back = count(group["came_back_another_day"]) if group["came_back_another_day"] else "none"
    return f" {count(group['unique_ips'])} did not say what they are, and {back} of those came back on another day."
