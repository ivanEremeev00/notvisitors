#!/usr/bin/env python3
"""Refresh src/notvisitors/data/ranges.json from the lists the vendors publish.

Maintainer script. Needs network. Run: python3 scripts/update_ranges.py
"""

import datetime
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "src/notvisitors/data/ranges.json"
GOOGLE = "https://developers.google.com/static/crawling/ipranges/"
SOURCES = {
    "openai-gptbot": "https://openai.com/gptbot.json",
    "openai-searchbot": "https://openai.com/searchbot.json",
    "openai-chatgpt-user": "https://openai.com/chatgpt-user.json",
    "openai-adsbot": "https://openai.com/adsbot.json",
    "anthropic": "https://claude.com/crawling/bots.json",
    "perplexity-bot": "https://www.perplexity.ai/perplexitybot.json",
    "perplexity-user": "https://www.perplexity.ai/perplexity-user.json",
    "mistral-user": "https://mistral.ai/mistralai-user-ips.json",
    "googlebot": GOOGLE + "common-crawlers.json",
    "google-special": GOOGLE + "special-crawlers.json",
    "google-user-agents": GOOGLE + "user-triggered-agents.json",
    "bingbot": "https://www.bing.com/toolbox/bingbot.json",
    "duckduckbot": "https://duckduckgo.com/duckduckbot.json",
    "duckassistbot": "https://duckduckgo.com/duckassistbot.json",
    "applebot": "https://search.developer.apple.com/applebot.json",
    "ccbot": "https://index.commoncrawl.org/ccbot.json",
}
CLOUDFLARE = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")


def get(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; notvisitors-ranges)"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read().decode()


def prefixes(url: str) -> list[str]:
    return sorted({p.get("ipv4Prefix") or p["ipv6Prefix"] for p in json.loads(get(url))["prefixes"]})


def main() -> None:
    with ThreadPoolExecutor(8) as pool:
        sets = dict(zip(SOURCES, pool.map(prefixes, SOURCES.values()), strict=True))
        cloudflare = [line for text in pool.map(get, CLOUDFLARE) for line in text.split()]
    empty = [name for name, values in sets.items() if not values]
    if empty or not cloudflare:
        sys.exit(f"empty list for {empty or 'cloudflare'}; nothing written")
    data = {
        "snapshot": datetime.datetime.now(datetime.UTC).date().isoformat(),
        "proxies": {"cloudflare": cloudflare},
        "sets": {name: {"url": SOURCES[name], "prefixes": sets[name]} for name in SOURCES},
    }
    TARGET.write_text(json.dumps(data, separators=(",", ":")).replace('},"', '},\n"') + "\n")
    print({name: len(values) for name, values in sets.items()})


if __name__ == "__main__":
    main()
