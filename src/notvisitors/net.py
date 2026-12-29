"""Addresses: who really sent a request, which published range it is in, and what DNS says about it."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError, as_completed
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__
from .registry import Agent

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
USER_AGENT = f"notvisitors/{__version__}"
DAY = 86400

# Outcomes of a check.
VERIFIED = "verified"  # in a published range, or reverse and forward DNS agree
SPOOFED = "spoofed"  # the vendor says how to recognise its bots, and this address fails that
UNLISTED = "unlisted"  # not in the bundled ranges; only --verify-dns can settle it
UNKNOWN = "unknown"  # needs a DNS lookup that was not made or did not finish
UNVERIFIABLE = "unverifiable"  # the vendor publishes nothing to check against


@lru_cache(maxsize=200_000)
def address(text: str) -> Address | None:
    text = text.strip().strip("[]")
    if text.count(":") == 1:  # 1.2.3.4:5678
        text = text.partition(":")[0]
    try:
        ip = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


class PrefixSet:
    """Membership in thousands of networks with a few dictionary lookups."""

    def __init__(self, prefixes: list[str]) -> None:
        self._nets: dict[tuple[int, int], set[int]] = {}
        for prefix in prefixes:
            net = ipaddress.ip_network(prefix, strict=False)
            shift = net.max_prefixlen - net.prefixlen
            self._nets.setdefault((net.version, shift), set()).add(int(net.network_address) >> shift)

    def __contains__(self, ip: Address | None) -> bool:
        if ip is None:
            return False
        number = int(ip)
        return any(v == ip.version and number >> shift in nets for (v, shift), nets in self._nets.items())


@lru_cache(maxsize=1)
def bundled_ranges() -> dict[str, Any]:
    return json.loads(resources.files(__package__).joinpath("data/ranges.json").read_text("utf-8"))


@lru_cache(maxsize=1)
def _cloudflare() -> PrefixSet:
    return PrefixSet(bundled_ranges()["proxies"]["cloudflare"])


@lru_cache(maxsize=200_000)
def is_proxy(text: str) -> bool:
    """A loopback, private or Cloudflare address: the hop in front of the server, not the visitor."""
    ip = address(text)
    if ip is None:
        return False
    if ip.version == 4 and ip in _DOCUMENTATION:
        return False
    return (
        ip.is_loopback
        or ip.is_link_local
        or any(ip in n for n in _PRIVATE if n.version == ip.version)
        or (ip in _cloudflare())
    )


_DOCUMENTATION = PrefixSet(["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"])
_PRIVATE = [
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]


def forwarded_client(peer: str, cf_connecting_ip: str, x_forwarded_for: str) -> str:
    """Believe forwarding headers only when a known proxy sent them, so a visitor cannot pick an address."""
    if not (cf_connecting_ip or x_forwarded_for) or not is_proxy(peer):
        return peer
    if address(cf_connecting_ip):
        return cf_connecting_ip.strip()
    for hop in reversed(x_forwarded_for.split(",")):
        if address(hop) and not is_proxy(hop.strip()):
            return hop.strip()
    return peer


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "notvisitors"


def _read_cache(name: str) -> dict[str, Any]:
    try:
        data = json.loads((cache_dir() / name).read_text("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_cache(name: str, data: dict[str, Any]) -> None:
    """Best effort. Owner-only, because the DNS cache holds the addresses of self-declared bots."""
    try:
        folder = cache_dir()
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = folder / f"{name}.{os.getpid()}.tmp"
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
            json.dump(data, out)
        temporary.replace(folder / name)
    except OSError:
        pass


def fetch(url: str, limit: int = 32 * 1024 * 1024, timeout: float = 15) -> bytes:
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError(f"not an http(s) URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
    with urllib.request.urlopen(request, timeout=timeout) as answer:
        return answer.read(limit)


def _prefixes(document: Any) -> list[str]:
    return [p.get("ipv4Prefix") or p["ipv6Prefix"] for p in document["prefixes"]]


class Verifier:
    """Checks that an address may use a bot's name. Offline by default; `online` adds DNS and fresh ranges."""

    def __init__(self, online: bool = False, extra_ranges: dict[str, Any] | None = None, use_cache: bool = True):
        self.online = online
        self.use_cache = use_cache
        data = bundled_ranges()
        self.snapshot: str = data["snapshot"]
        self._sources = {name: entry["url"] for name, entry in data["sets"].items()}
        self._raw = {name: list(entry["prefixes"]) for name, entry in data["sets"].items()}
        for name, prefixes in (extra_ranges or {}).items():
            self._raw.setdefault(name, []).extend(prefixes)
        self._sets: dict[str, PrefixSet] = {}
        self.fresh: set[str] = set()
        self.warnings: list[str] = []

    def _set(self, name: str) -> PrefixSet:
        if name not in self._sets:
            self._sets[name] = PrefixSet(self._raw.get(name, []))
        return self._sets[name]

    def _refresh(self, names: set[str]) -> None:
        cache = _read_cache("ranges.json") if self.use_cache else {}
        now = time.time()

        def one(name: str) -> tuple[str, list[str] | None]:
            hit = cache.get(name)
            if isinstance(hit, dict) and now - hit.get("ts", 0) < DAY:
                return name, hit["prefixes"]
            try:
                found = _prefixes(json.loads(fetch(self._sources[name])))
                PrefixSet(found)  # raises on anything that is not a network
                return name, found or None
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                return name, None

        known = sorted(n for n in names if n in self._sources)
        with ThreadPoolExecutor(8) as pool:
            for name, found in pool.map(one, known):
                if found is None:
                    self.warnings.append(f"could not refresh the {name} ranges; used the list of {self.snapshot}")
                    continue
                self._raw[name] = [*self._raw[name], *found]
                self._sets.pop(name, None)
                self.fresh.add(name)
                cache.setdefault(name, {"ts": now, "prefixes": found})
                if now - cache[name].get("ts", 0) >= DAY:
                    cache[name] = {"ts": now, "prefixes": found}
        if self.use_cache:
            _write_cache("ranges.json", cache)

    def check_all(self, claims: set[tuple[str, str]], agents: dict[str, Agent]) -> dict[tuple[str, str], str]:
        """claims: (agent name, address). Returns an outcome for each."""
        if self.online:
            self._refresh({r for name, _ in claims for r in agents[name].ranges})
        out: dict[tuple[str, str], str] = {}
        lookups: list[tuple[str, str]] = []
        for claim in claims:
            agent, ip = agents[claim[0]], address(claim[1])
            if not agent.ranges and not agent.rdns:
                out[claim] = UNVERIFIABLE
            elif any(ip in self._set(name) for name in agent.ranges):
                out[claim] = VERIFIED
            elif not self.online:
                out[claim] = (
                    UNLISTED
                    if agent.ranges and not agent.ranges_incomplete
                    else UNKNOWN
                    if agent.rdns
                    else UNVERIFIABLE
                )
            elif agent.rdns:
                lookups.append(claim)
            elif agent.ranges_incomplete:
                out[claim] = UNVERIFIABLE
            else:
                out[claim] = SPOOFED if set(agent.ranges) <= self.fresh else UNLISTED
        if lookups:
            out.update(self._lookup(lookups, agents))
        return out

    def _lookup(self, claims: list[tuple[str, str]], agents: dict[str, Agent]) -> dict[tuple[str, str], str]:
        cache = _read_cache("rdns.json") if self.use_cache else {}
        now = time.time()
        cache = {k: v for k, v in cache.items() if isinstance(v, list) and len(v) == 2 and now - v[1] < 7 * DAY}
        out: dict[tuple[str, str], str] = {}
        pending = []
        for claim in claims:
            hit = cache.get("|".join(claim))
            if hit:
                out[claim] = hit[0]
            else:
                pending.append(claim)
        pool = ThreadPoolExecutor(32)
        jobs = {pool.submit(rdns_check, ip, agents[name].rdns): (name, ip) for name, ip in pending}
        try:
            for job in as_completed(jobs, timeout=20 + len(jobs) / 8):
                out[jobs[job]] = job.result()
        except TimeoutError:
            self.warnings.append("some DNS lookups did not finish; run again to use the cache and complete them")
        pool.shutdown(wait=False, cancel_futures=True)
        for claim in pending:
            result = out.setdefault(claim, UNKNOWN)
            if result != UNKNOWN:
                cache["|".join(claim)] = [result, now]
            elif agents[claim[0]].ranges_incomplete:
                out[claim] = UNVERIFIABLE
        if self.use_cache:
            _write_cache("rdns.json", cache)
        return out


def rdns_check(ip: str, suffixes: tuple[str, ...]) -> str:
    """Forward-confirmed reverse DNS, the method Google, Microsoft, Apple and Yandex document."""
    try:
        host = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
    except socket.herror as error:
        return SPOOFED if error.errno == 1 else UNKNOWN  # 1: HOST_NOT_FOUND, 2: TRY_AGAIN
    except OSError:
        return UNKNOWN
    if not host.endswith(suffixes):
        return SPOOFED
    try:
        found = {address(info[4][0]) for info in socket.getaddrinfo(host, None)}
    except OSError:
        return UNKNOWN
    return VERIFIED if address(ip) in found else SPOOFED
