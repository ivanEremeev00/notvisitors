from __future__ import annotations

import gzip

import pytest
from conftest import CHROME, CLAUDEBOT, GPTBOT, REAL, T0, agent, hit

from notvisitors import sitemap
from notvisitors.analyze import kind_of
from notvisitors.sitemap import SitemapError, page_key

DAY = 86400


def write(path, urls, index=False):
    outer, inner = ("sitemapindex", "sitemap") if index else ("urlset", "url")
    path.write_text(
        f'<?xml version="1.0"?><{outer} xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(f"<{inner}><loc>{u}</loc></{inner}>" for u in urls)
        + f"</{outer}>"
    )
    return path


def test_sitemap_coverage(analyze, tmp_path):
    pages = sitemap.load(
        str(
            write(
                tmp_path / "sitemap.xml", [f"https://www.site.example/{p}" for p in ("", "a/", "b", "c%20d", "never")]
            )
        )
    )
    ip = REAL["ClaudeBot"]
    report = analyze(
        hit("/", ua=CLAUDEBOT, ip=ip),
        hit("/a.md", ua=CLAUDEBOT, ip=ip),
        hit("/b/", ua=CLAUDEBOT, ip=ip),
        hit("/c%20d?x=1", ua=CLAUDEBOT, ip=ip),
        hit("/never", ua=CLAUDEBOT, ip=ip, status=404),
        hit("/never", ua=CLAUDEBOT, ip=ip, host="other.example"),
        hit("/", ua=GPTBOT, ip=REAL["GPTBot"]),
        hit("/never"),
        sitemap=pages,
    )
    assert (agent(report, "ClaudeBot")["sitemap_covered"], agent(report, "ClaudeBot")["sitemap_pct"]) == (4, 80.0)
    assert report["sitemap"]["by_agent"][1] == {"name": "GPTBot", "category": "ai_crawler", "covered": 1, "pct": 20.0}
    assert report["sitemap"]["unread_examples"] == ["/never"]  # a person read it, no AI agent did


def test_sitemap_without_hosts_in_the_log(analyze, tmp_path):
    pages = sitemap.load(str(write(tmp_path / "s.xml", ["https://site.example/", "https://site.example/a"])))
    assert agent(analyze(hit("/a", ua=GPTBOT, host=""), sitemap=pages), "GPTBot")["sitemap_covered"] == 1


def test_sitemap_index_gzip_and_list(tmp_path):
    write(tmp_path / "one.xml", ["https://e.example/1", "https://e.example/x?a=1&amp;b=2"])
    (tmp_path / "two.xml.gz").write_bytes(gzip.compress(write(tmp_path / "t", ["https://e.example/2"]).read_bytes()))
    index = write(
        tmp_path / "index.xml", ["https://e.example/maps/one.xml", "https://e.example/two.xml.gz"], index=True
    )
    assert {p for _, p in sitemap.load(str(index)).urls} == {"/1", "/x", "/2"}
    (tmp_path / "list.txt").write_text("https://e.example/1\n\nhttps://e.example/2\n")
    assert len(sitemap.load(str(tmp_path / "list.txt")).urls) == 2


def test_sitemap_from_url(monkeypatch):
    asked = []

    def fetch(url):
        asked.append(url)
        return (
            b"<sitemapindex><sitemap><loc>https://e.example/s0.xml</loc></sitemap><sitemap><loc>https://e.example/sitemap.xml</loc></sitemap></sitemapindex>"
            if url.endswith("sitemap.xml")
            else b"<urlset><url><loc><![CDATA[https://e.example/p]]></loc></url></urlset>"
        )

    monkeypatch.setattr(sitemap, "fetch", fetch)
    assert sitemap.load("https://e.example").urls == {("e.example", "/p")}
    assert asked == ["https://e.example/sitemap.xml", "https://e.example/s0.xml"]  # and a loop ends


def test_bad_sitemaps(tmp_path):
    (tmp_path / "empty.xml").write_text("<urlset></urlset>")
    (tmp_path / "bad.gz").write_bytes(b"\x1f\x8bnope")
    for name in ("empty.xml", "bad.gz", "missing.xml"):
        with pytest.raises(SitemapError):
            sitemap.load(str(tmp_path / name))


def test_page_key():
    assert {page_key(p) for p in ("/a", "/a/", "/a.html", "/a.md", "/a/index.html", "/a/index.md", "/a?x")} == {"/a"}
    assert {page_key(p) for p in ("/", "/index.html", "/index.md")} == {"/"}


@pytest.mark.parametrize(
    ("path", "ctype", "kind"),
    [
        ("/", "", "html"),
        ("/a.html", "", "html"),
        ("/a.md", "", "markdown"),
        ("/a/", "text/markdown; charset=utf-8", "markdown"),
        ("/a.md", "text/html", "html"),
        ("/llms.txt", "", "llms_txt"),
        ("/llms-full.txt", "text/plain", "llms_txt"),
        ("/llms.txt", "text/html", "html"),
        ("/.well-known/mcp.json", "", "manifest"),
        ("/.well-known/agent-card.json", "application/json", "manifest"),
        ("/openapi.json", "", "manifest"),
        ("/robots.txt", "text/plain", "robots_txt"),
        ("/sitemap-0.xml", "", "sitemap"),
        ("/x.css", "", "asset"),
        ("/_next/static/a", "", "asset"),
        ("/feed.xml", "", "feed"),
        ("/api/users", "", "other"),
        ("/data.csv", "", "other"),
    ],
)
def test_kinds(path, ctype, kind):
    assert kind_of(path, ctype) == kind


def test_markdown_adoption_and_tokens(analyze):
    ip = REAL["ClaudeBot"]
    report = analyze(
        hit("/a", ua=CLAUDEBOT, ip=ip, size=40_000, ctype="text/html"),
        hit("/b", ua=CLAUDEBOT, ip=ip, size=10_000, ctype="text/html", compressed=True),  # counted as 40 KB of text
        hit("/a", ua=CLAUDEBOT, ip=ip, size=4_000, ctype="text/markdown", accept="text/markdown, text/html;q=0.5"),
        hit("/llms.txt", ua=CLAUDEBOT, ip=ip, size=400),
        hit("/.well-known/mcp.json", ua=CLAUDEBOT, ip=ip, size=400),
    )
    f = report["formats"]
    assert (f["html"], f["markdown"], f["llms_txt"], f["manifest"], f["asked_for_markdown"]) == (2, 1, 1, 1, 1)
    assert (f["avg_tokens_html"], f["avg_tokens_markdown"], f["est_tokens_avoidable"]) == (10_000, 1_000, 18_000)
    assert f["markdown_share_pct"] == 33.3
    assert agent(report, "ClaudeBot")["pages"] == 2


def test_no_saving_is_claimed_without_markdown(analyze):
    assert analyze(hit("/a", ua=GPTBOT))["formats"]["est_tokens_avoidable"] is None


def test_bandwidth(analyze):
    report = analyze(hit(size=100), hit("/a.css", size=200), hit(ua=GPTBOT, size=700))
    assert (report["bandwidth"]["people"], report["bandwidth"]["bots"], report["bandwidth"]["bots_pct"]) == (
        300,
        700,
        70.0,
    )


def test_referrals(analyze):
    def visit(n, **more):
        ip = f"203.0.113.{n}"
        return [hit(more.pop("path", "/"), ip=ip, **more), hit("/a.css", ip=ip, referer="https://site.example/")]

    report = analyze(
        *visit(1, referer="https://chatgpt.com/"),
        *visit(2, path="/?utm_source=chatgpt.com"),
        *visit(3, referer="https://www.perplexity.ai/search"),
        *visit(4, referer="https://claude.ai/chat/1"),
        *visit(5, referer="https://www.google.co.uk/"),
        *visit(6, referer="https://www.bing.com/search?q=secret"),
        *visit(7, referer="https://news.ycombinator.com/item?id=1"),
        *visit(8, referer="https://blog.example/post"),
        *visit(9, referer="https://site.example/"),
        *visit(10, referer="https://gemini.google.com/"),
        *visit(11, referer="http://[bad"),
        *visit(12, referer="https://google.evil.example/"),
        hit(ua=GPTBOT, referer="https://chatgpt.com/"),
    )
    refs = {k: {x["name"]: x["visitors"] for x in v} for k, v in report["people"]["referrals"].items()}
    assert refs["ai"] == {"ChatGPT": 2, "Perplexity": 1, "Claude": 1, "Gemini": 1}
    assert refs["search"] == {"Google": 1, "Bing": 1}
    assert refs["social"] == {"Hacker News": 1}
    assert refs["other"] == {"blog.example": 1, "google.evil.example": 1}


def test_live_reads_and_last_week(analyze):
    ua = "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)"
    report = analyze(
        hit("/a", ua=ua, ts=T0),
        hit("/a", ua=ua, ts=T0 + 9 * DAY),
        hit("/b", ua=ua, ts=T0 + 10 * DAY),
        hit("/gone", ua=ua, ts=T0 + 10 * DAY, status=404),
    )
    live = report["live_ai"]
    assert live["page_reads"] == 3
    assert live["top_pages"][0] == {"path": "/a", "reads": 2}
    assert report["window"]["days"] == 10
    assert live["last_7_days"] == 2


def test_unique_addresses_group_ipv6_by_64(analyze):
    report = analyze(
        *[hit(ip=f"2001:db8:0:1::{i}") for i in range(1, 6)],
        hit(ip="2001:db8:0:2::1"),
        hit(ip="203.0.113.1"),
        hit(ip="203.0.113.2"),
    )
    assert report["totals"]["unique_ips"] == 4


def test_exclude_host_since(analyze):
    hits = [hit(ip="203.0.113.1"), hit(ip="203.0.113.2"), hit(host="b.example"), hit(ts=T0 - DAY)]
    assert analyze(*hits, exclude=["203.0.113.1", "2001:db8::/32"])["totals"]["requests"] == 3
    assert analyze(*hits, host="b.example")["totals"]["requests"] == 1
    assert analyze(*hits, since=T0)["totals"]["requests"] == 3


def test_notes(analyze):
    assert any("no page files" in n for n in analyze(hit("/", ua=CHROME))["notes"])
    assert any("User-Agent" in n for n in analyze(hit(ua=""))["notes"])
    assert analyze(hit(), hit("/a.css"))["notes"] == []


def test_lines_without_time(analyze):
    report = analyze(hit(ts=None))
    assert report["window"] == {"start": None, "end": None, "days": 0}
    assert report["timeline"]["buckets"] == []
