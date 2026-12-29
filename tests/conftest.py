from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from notvisitors.analyze import Analyzer
from notvisitors.net import Verifier
from notvisitors.parse import Hit
from notvisitors.registry import Registry

T0 = datetime(2026, 12, 20, 12, tzinfo=timezone.utc).timestamp()
CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)
GPTBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.4; +https://openai.com/gptbot)"
CLAUDEBOT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
# Addresses inside ranges the vendors publish. They belong to the vendors, not to a visitor.
REAL = {"GPTBot": "132.196.86.7", "ClaudeBot": "216.73.216.9", "Googlebot": "66.249.66.1", "bingbot": "157.55.39.20"}


@pytest.fixture(scope="session")
def registry() -> Registry:
    return Registry.load()


@pytest.fixture(autouse=True)
def no_network(monkeypatch, tmp_path):
    """Any test that reaches the network by accident fails."""

    def refuse(*args, **kwargs):
        raise AssertionError(f"network call: {args}")

    monkeypatch.setattr("socket.gethostbyaddr", refuse)
    monkeypatch.setattr("socket.getaddrinfo", refuse)
    monkeypatch.setattr("urllib.request.urlopen", refuse)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.delenv("FORCE_COLOR", raising=False)


def hit(
    path="/", ua=CHROME, ip="203.0.113.5", ts=T0, method="GET", status=200, size=1000, host="site.example", **more
) -> Hit:
    path, _, query = path.partition("?")
    return Hit(ts=ts, ip=ip, method=method, host=host, path=path, query=query, status=status, size=size, ua=ua, **more)


def caddy(
    path="/",
    ua=CHROME,
    ip="203.0.113.5",
    ts=T0,
    method="GET",
    status=200,
    size=1000,
    host="site.example",
    headers=None,
    resp=None,
    **req,
) -> str:
    return json.dumps(
        {
            "level": "info",
            "ts": ts,
            "logger": "http.log.access.log0",
            "msg": "handled request",
            "request": {
                "remote_ip": ip,
                "client_ip": ip,
                "proto": "HTTP/2.0",
                "method": method,
                "host": host,
                "uri": path,
                "headers": {"User-Agent": [ua], **{k: [v] for k, v in (headers or {}).items()}},
                **req,
            },
            "duration": 0.001,
            "size": size,
            "status": status,
            "resp_headers": {"Content-Type": ["text/html; charset=utf-8"], **(resp or {})},
        }
    )


@pytest.fixture
def analyze(registry):
    def run(*hits: Hit, online=False, sitemap=None, extra_ranges=None, **options) -> dict:
        analyzer = Analyzer(registry, **options)
        for h in hits:
            analyzer.add(h)
        return analyzer.report(Verifier(online, extra_ranges, use_cache=False), sitemap)

    return run


def category(report: dict, key: str) -> dict:
    return next(c for c in report["categories"] if c["id"] == key)


def agent(report: dict, name: str) -> dict:
    return next(a for a in report["agents"] if a["name"] == name)
