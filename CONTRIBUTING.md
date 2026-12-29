# Contributing

## Add or fix a bot

Add one line to [`src/notvisitors/data/agents.json`](src/notvisitors/data/agents.json):

```json
{"name": "ExampleBot", "category": "ai_crawler", "operator": "Example Inc.", "ua": ["ExampleBot"], "url": "https://example.com/bot", "purpose": "search"},
```

| Field | Meaning |
|---|---|
| `ua` | Literals, not patterns. Case does not matter. Each has at least 4 characters and must start at a word boundary. |
| `category` | `live_ai`, `ai_crawler`, `search_engine`, `mcp_prober`, `mcp_client`, `link_preview`, `other_bot` or `scanner` |
| `purpose` | For AI crawlers: `training`, `search` or `ads` |
| `rdns` | Host suffixes the vendor documents for reverse DNS, starting with a dot |
| `ranges` | Names of sets in `ranges.json`. Add the vendor's URL to `scripts/update_ranges.py` and run it. |
| `ranges_incomplete` | The vendor's list may not cover this bot, so a miss proves nothing |

The first match wins, so put a specific name above a general one. A test checks that no entry is hidden by another.

In the pull request, link to the vendor's page or paste a User-Agent from your log. **Remove addresses and e-mails first.**

## Work on the code

```sh
uv sync
uv run pytest
uv run ruff check && uv run ruff format --check
```

The package itself uses only the standard library. After changing the report, run `scripts/make_schema.py`; after changing its look, `scripts/make_docs.py`. The demo log is made by `scripts/make_demo.py` and contains only addresses reserved for documentation. Never commit a real log.
