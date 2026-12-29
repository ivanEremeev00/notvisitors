# notvisitors

**Most hits in your server log are not visitors.** This tells you what they are: people, AI assistants, AI crawlers, MCP directory probers, impostors or scanners.

```sh
uvx --from git+https://github.com/ivanEremeev00/notvisitors notvisitors --demo
```

It reads the log your web server already writes. No script on your pages, no cloud, no account, no dependencies. Nothing leaves your computer unless you ask for it.

![Terminal dashboard on the demo log](docs/terminal.svg)

[Walk through the demo](https://tgharbor.fyi/research/notvisitors-demo/) ([in Russian](https://tgharbor.fyi/ru/research/notvisitors-demo/)) or [open its HTML report](https://tgharbor.fyi/research/notvisitors-demo/report.html), which has no JavaScript.

## Why it exists

In 2.6 days, 309 addresses called my MCP server (one server, two hostnames). 229 of them were bots.

| Who called `POST /mcp` | Addresses | Calls |
|---|---:|---:|
| Bots by their User-Agent: directories, graders, uptime checks and the like (195 different names) | 229 | 2,827 |
| Did not say what they are | 79 | 512 |
| Another bot (BuiltWith) | 1 | 2 |

Of the 79 that did not say, 31 made three or more calls and came back on another day. That is not a count of users: someone who tried the server for one afternoon would be among the other 48, and one address can be a whole office. The log cannot settle it, but it does rule out 229.

The nine busiest probers made 44% of all calls. On the same site ClaudeBot read 141 of the 143 pages in the sitemap. It took the Markdown version 141 times and the HTML version 548 times. An average HTML page there costs an AI agent about 10,000 tokens, and the Markdown version about 2,000, estimated from size.

A second site, tgharbor.fyi, had a different surprise. Over 43.5 days one address used the names of 23 different bots, among them GPTBot, ClaudeBot and Googlebot, and 65.5% of requests came from scanners at 208 addresses.

## Use it

```sh
alias notvisitors='uvx --from git+https://github.com/ivanEremeev00/notvisitors notvisitors'

notvisitors access.log access.log.1.gz                    # terminal dashboard
sudo cat /var/log/caddy/access.log | notvisitors -        # when the log needs root
notvisitors access.log --exclude 203.0.113.7              # leave yourself out
notvisitors access.log --html report.html                 # one file, works offline
notvisitors access.log --json | jq .mcp                   # for scripts and agents
notvisitors access.log --sitemap https://example.com/sitemap.xml
notvisitors access.log --verify-dns                       # catch fake Googlebots
```

Needs Python 3.11 or newer. It reads about 25,000 lines a second.

**Logs it reads**, detected line by line, plain or gzip: Caddy JSON, nginx combined (also with extra fields), Apache combined and vhost_combined, Cloudflare Logpush JSONL.

![HTML report](docs/report.png)

## What it tells you

- **Who is in the log.** Eleven groups. An assistant opening a page for someone (`ChatGPT-User`, `Claude-User`, `Perplexity-User`) is kept apart from crawlers that collect pages for training or search (`GPTBot`, `ClaudeBot`, `OAI-SearchBot`).
- **Who really calls your MCP endpoint.** Probers, known AI clients, and callers that do not say, with how many of those came back on another day.
- **Which bots are fake.** `--verify-dns` checks reverse and forward DNS and the address ranges the vendors publish. Without it, the bundled copy of those ranges is used and being missing from it is not enough to be called fake.
- **How much of your sitemap each bot has read**, and which pages no AI agent has read.
- **Whether AI agents take your Markdown** (`.md`, `Accept: text/markdown`, `/llms.txt`, `/.well-known/mcp.json`) or the full HTML, and roughly how many tokens that costs.
- **Where people come from**, including ChatGPT, Perplexity, Claude and Gemini.

## Share it

`--card card.svg` (or `.png`) makes a 1200×630 card. `--badge badge.svg` makes a badge for your README:

![AI assistant reads](docs/badge.svg)

![Share card](docs/card.svg)

## Privacy

Visitors are counted by a hash with a random key. Addresses are in memory while the program runs and are never written to a report, card, badge or JSON. Query strings are cut off. Addresses and e-mails inside paths, hostnames and User-Agents are masked where recognised, including percent-encoded and dashed forms, but an unusual spelling can get through. Page paths are shown, so look before you publish a report.

`--verify-dns` sends the addresses of self-declared bots to your DNS resolver and downloads the vendors' lists. Results are cached in `~/.cache/notvisitors`, readable only by you. `--no-cache` turns that off.

## What it cannot know

- **"People" is an estimate that can miss in both directions.** A person is a browser with a plausible version that loaded a page and its files and did nothing a scanner does. A good headless browser passes. Someone with an outdated desktop browser does not.
- **It does not count the users of your MCP server.** A log does not say who is behind `node` or `python-httpx`, or how many people share an address.
- **A live AI read is not a citation.** The assistant opened your page during a chat. Whether it quoted you is not in your log.
- **A crawler with a browser's User-Agent** counts as an unconfirmed browser, not as a crawler.
- **Tokens are estimates**: four bytes each, and compressed answers are counted at four times their size.
- **Behind a CDN**, cached pages never reach your server. If the server logs the proxy's address instead of the visitor's, you get a warning.

How each decision is made: [docs/how-it-decides.md](docs/how-it-decides.md).

## Add a bot

The list is one JSON file, [`agents.json`](src/notvisitors/data/agents.json), with about 350 entries, one per line. Two hundred of them are MCP probers. If you run one or see a new one, [send a line](CONTRIBUTING.md).

## For AI agents

[`AGENTS.md`](AGENTS.md) explains the repository, [`skills/notvisitors/SKILL.md`](skills/notvisitors/SKILL.md) lets a coding agent audit a log for you, and `--json` follows [this schema](docs/report.schema.json).

## License

MIT. Built by Ivan Eremeev · [TG Harbor](https://tgharbor.fyi/)
