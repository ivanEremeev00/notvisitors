"""Which sitemap URLs were read."""

from __future__ import annotations

import gzip
import html
import io
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

from .net import fetch

MAX_FILES = 200
MAX_BYTES = 64 * 1024 * 1024
_LOC = re.compile(r"<(?:\w+:)?loc\b[^>]*>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</(?:\w+:)?loc>", re.S | re.I)
_INDEX_FILES = re.compile(r"/index\.(?:html?|md|php)$", re.I)
_MIRROR = re.compile(r"\.(?:html?|mdx?)$", re.I)


class SitemapError(Exception):
    pass


def page_key(path: str) -> str:
    """One key for /a, /a/, /a.html, /a.md and /a/index.md: the same page in another wrapper."""
    path = unquote(path.partition("?")[0])
    path = _INDEX_FILES.sub("/", path)
    return _MIRROR.sub("", path).rstrip("/") or "/"


def _bare(host: str) -> str:
    return host.removeprefix("www.")


@dataclass
class Sitemap:
    label: str
    urls: set[tuple[str, str]] = field(default_factory=set)  # (host, page key)

    def covered(self, paths: Iterable[tuple[str, str]]) -> set[tuple[str, str]]:
        """Many logs do not record a host. Then the path alone decides."""
        exact, anywhere = set(), set()
        for host, path in paths:
            if host:
                exact.add((_bare(host), page_key(path)))
            else:
                anywhere.add(page_key(path))
        return {
            url
            for url in self.urls
            if url in exact or url[1] in anywhere or (not url[0] and any(url[1] == p for _, p in exact))
        }


def _unpack(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as packed:
                data = packed.read(MAX_BYTES)
        except (OSError, EOFError) as error:
            raise SitemapError(f"damaged gzip: {error}") from None
    return data.decode("utf-8-sig", "replace")


def _read(location: str) -> str:
    try:
        if re.match(r"https?://", location, re.I):
            return _unpack(fetch(location))
        return _unpack(Path(location).read_bytes())
    except (OSError, ValueError) as error:
        raise SitemapError(f"cannot read sitemap {location}: {error}") from None


def load(source: str) -> Sitemap:
    """A URL or a file: sitemap XML, a sitemap index, gzip of either, or a plain list of URLs."""
    remote = bool(re.match(r"https?://", source, re.I))
    if remote and not urlsplit(source).path.strip("/"):
        source = urljoin(source, "/sitemap.xml")
    result = Sitemap(label=source if remote else Path(source).name)
    queue, seen = [source], set()
    while queue:
        location = queue.pop(0)
        if location in seen or len(seen) >= MAX_FILES:
            continue
        seen.add(location)
        text = _read(location)
        found = [html.unescape(u) for u in _LOC.findall(text)]
        if not found and "<" not in text[:200]:
            found = [line.strip() for line in text.splitlines() if line.strip().startswith(("http", "/"))]
        if re.search(r"<(?:\w+:)?sitemapindex\b", text[:5000], re.I):
            # An index on disk stays offline: its parts are looked for in the same folder.
            queue += found if remote else [str(Path(source).parent / Path(urlsplit(u).path).name) for u in found]
            continue
        for url in found:
            parts = urlsplit(url)
            result.urls.add((_bare((parts.hostname or "").lower()), page_key(parts.path or "/")))
    if not result.urls:
        raise SitemapError(f"no URLs in sitemap {source}")
    return result
