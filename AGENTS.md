# AGENTS.md

`notvisitors` is a Python 3.11+ command line tool that classifies the clients in a web server log. Standard library only.

- To audit a log for someone, follow `skills/notvisitors/SKILL.md`.
- Check your changes: `uv run pytest && uv run ruff check && uv run ruff format --check`

| File | Job |
|---|---|
| `src/notvisitors/parse.py` | One log line to one `Hit` |
| `src/notvisitors/net.py` | Addresses, published ranges, DNS checks, cache |
| `src/notvisitors/registry.py` | What a User-Agent says |
| `src/notvisitors/analyze.py` | Groups hits by visitor, decides, builds the report dictionary |
| `src/notvisitors/render_*.py` | Terminal, HTML, SVG. They read only the report dictionary |
| `src/notvisitors/data/agents.json` | Known bots |
| `src/notvisitors/data/rules.json` | Attack paths and referrers |

Rules that must hold:

- No visitor address, e-mail or query string in any output, as far as `text.clean()` can recognise one. Text from a log goes through `text.clean()` before it enters the report.
- No network access without `--verify-dns` or a `--sitemap` URL.
- Do not call a bot fake because a check could not run.
- New report fields: update `docs/report.schema.json` with `scripts/make_schema.py`. Renaming or removing one means a new `schema_version`.
