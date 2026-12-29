# How it decides

A visitor is one address with one User-Agent. IPv6 addresses count by /64. Rules are tried in this order.

1. **Impostor.**
   - The name exists only in robots.txt (`Google-Extended`, `Applebot-Extended`). No real request carries it.
   - The address uses the names of bots from two or more companies, and none of them checks out.
   - The name does not match the bundled address ranges, and the visitor also asked for something like `/.env`.
   - With `--verify-dns`: the address is outside the vendor's current ranges, and reverse DNS (where the vendor supports it) does not lead back to the vendor. If a lookup fails or a list cannot be downloaded, nobody is accused.
2. **A name in [`agents.json`](../src/notvisitors/data/agents.json).** The first match wins and sets the group.
3. **Scanner.** The address asked for a path from `attack_paths` in [`rules.json`](../src/notvisitors/data/rules.json) once, or got an error for two paths from `suspicious_when_missing` (five if it also loads page files like a browser). Other unlisted User-Agents from that address are scanners too.
4. **MCP prober.** The User-Agent says it is automated (a URL, `bot`, `probe`, `check`, `index` and so on), and that name has called an MCP endpoint.
5. **Other bot.** The User-Agent says it is automated and has not called an MCP endpoint.
6. **MCP caller.** Called an MCP endpoint and said nothing about itself, for example `node`.
7. **People.** A browser that loaded at least one page and one page file.
8. **Browser, unconfirmed.** Any other browser, and every browser from an address that used a desktop version that is made up or about two years behind at the time of the log. Desktop Chrome has sent `NNN.0.0.0` since version 101, so `Chrome/117.0.5938.132` did not come from Chrome. Windows 7 and 8 are left alone.
9. **Other bot.** Everything else, such as `curl`.

## The MCP section

An MCP call is a `POST` to a path ending in `/mcp` or `/sse`, or matching `--mcp-path`. An address is counted once, in the first group that fits: known AI client, prober, other bot, did not say. An address that did not say counts as having come back if it made three or more calls (one session is at least three: initialize, initialized and a request) on two or more days (UTC), and never also called as a prober. That is not a count of users. A user who came for one day is left out, a script that runs every day is counted, and one address can be many people.

## Client addresses

`Cf-Connecting-Ip` and `X-Forwarded-For` are used only when the connection came from a private, loopback or Cloudflare address. Otherwise a visitor could write any address there.

## Sitemap coverage

`/a`, `/a/`, `/a.html`, `/a.md` and `/a/index.html` are the same page. Only answers with status 2xx or 304 count. If the log has hostnames, they have to match the sitemap, with or without `www.`.
