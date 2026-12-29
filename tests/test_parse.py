from __future__ import annotations

import gzip
import json

import pytest
from conftest import T0, caddy

from notvisitors.parse import CADDY, CLOUDFLARE, COMBINED, MAX_LINE, parse_line, read_lines


def test_caddy():
    name, h = parse_line(
        caddy(
            "/docs/?q=1",
            headers={"Referer": "https://chatgpt.com/", "Accept": "text/markdown"},
            resp={"Content-Encoding": ["gzip"]},
        )
    )
    assert name == CADDY
    assert (h.path, h.query, h.method, h.status, h.size, h.ip, h.host) == (
        "/docs/",
        "q=1",
        "GET",
        200,
        1000,
        "203.0.113.5",
        "site.example",
    )
    assert (h.referer, h.accept, h.compressed, h.ts) == ("https://chatgpt.com/", "text/markdown", True, T0)
    assert h.ctype.startswith("text/html")


@pytest.mark.parametrize(
    "ts", ["2026-12-20T12:00:00Z", "2026-12-20T12:00:00.000+0000", "2026/12/20 12:00:00", T0, T0 * 1000, str(T0)]
)
def test_caddy_time_formats(ts):
    assert parse_line(caddy(ts=ts))[1].ts == T0


def test_nginx_combined():
    line = '203.0.113.9 - - [20/Dec/2026:14:00:00 +0200] "GET /a?b=c HTTP/2.0" 200 512 "https://www.google.com/" "Mozilla/5.0 (compatible; GPTBot/1.4)"'
    name, h = parse_line(line)
    assert name == COMBINED
    assert (h.ts, h.path, h.query, h.size, h.ua, h.referer) == (
        T0,
        "/a",
        "b=c",
        512,
        "Mozilla/5.0 (compatible; GPTBot/1.4)",
        "https://www.google.com/",
    )


def test_nginx_extended_uses_forwarded_address_only_behind_a_proxy():
    tail = '[20/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8" "198.51.100.7" rt=0.01'
    assert parse_line(f"10.0.0.2 - - {tail}")[1].ip == "198.51.100.7"
    assert parse_line(f"203.0.113.9 - - {tail}")[1].ip == "203.0.113.9"  # a visitor cannot choose an address


def test_nginx_escapes_and_garbage_requests():
    h = parse_line('203.0.113.9 - - [20/Dec/2026:12:00:00 +0000] "\\x16\\x03\\x01\\x00" 400 150 "-" "-"')[1]
    assert h.method == "" and h.ua == ""
    h = parse_line(
        '203.0.113.9 - - [20/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "a \\x22b\\x22 \\xD0\\x96"'
    )[1]
    assert h.ua == 'a "b" Ж'


def test_apache_combined_vhost_and_common():
    h = parse_line(
        '203.0.113.9 - frank smith [20/Dec/2026:07:00:00 -0500] "HEAD /x HTTP/1.1" 304 - "-" "say \\"hi\\""'
    )[1]
    assert (h.ts, h.size, h.method, h.ua) == (T0, 0, "HEAD", 'say "hi"')
    h = parse_line('shop.example:443 2001:db8::7 - - [20/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 9 "-" "curl/8"')[
        1
    ]
    assert (h.host, h.ip) == ("shop.example", "2001:db8::7")
    assert parse_line('203.0.113.9 - - [20/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 9')[1].ua == ""


@pytest.mark.parametrize("stamp", ["2026-12-20T12:00:00Z", int(T0), int(T0 * 1e9)])
def test_cloudflare(stamp):
    name, h = parse_line(
        json.dumps(
            {
                "ClientIP": "2001:db8::1",
                "ClientRequestHost": "site.example",
                "ClientRequestMethod": "GET",
                "ClientRequestURI": "/p?x=1",
                "ClientRequestUserAgent": "ClaudeBot/1.0",
                "ClientRequestReferer": "https://claude.ai/",
                "EdgeResponseStatus": 200,
                "EdgeResponseBytes": 777,
                "EdgeStartTimestamp": stamp,
                "EdgeResponseContentType": "text/html",
            }
        )
    )
    assert name == CLOUDFLARE
    assert (h.ip, h.path, h.query, h.size, h.ts, h.ua, h.ctype) == (
        "2001:db8::1",
        "/p",
        "x=1",
        777,
        T0,
        "ClaudeBot/1.0",
        "text/html",
    )


def test_caddy_behind_cloudflare():
    headers = {"Cf-Connecting-Ip": "198.51.100.9"}
    assert parse_line(caddy(ip="104.16.0.1", headers=headers))[1].ip == "198.51.100.9"
    assert parse_line(caddy(ip="203.0.113.5", headers=headers))[1].ip == "203.0.113.5"
    assert (
        parse_line(caddy(ip="127.0.0.1", headers={"X-Forwarded-For": "1.1.1.1, 198.51.100.4, 10.0.0.1"}))[1].ip
        == "198.51.100.4"
    )


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "garbage",
        "{",
        "{}",
        "[]",
        "null",
        '{"request": 5}',
        '{"request": {}}',
        '{"request": null, "ts": 1}',
        '{"ClientIP": 1}',
        "203.0.113.9 - - [bad",
        "\x00\x01\x02",
        '{"a":' * 5000,
        '{"ts": 1e999, "msg": "x"}',
        '"request"',
    ],
)
def test_bad_lines_are_skipped(line):
    assert parse_line(line) is None


def test_odd_but_usable_lines():
    assert (
        parse_line(json.dumps({"ts": None, "request": {"uri": "/", "headers": None}, "resp_headers": "x"}))[1].status
        == 0
    )
    assert (
        parse_line(json.dumps({"ts": {}, "request": {"uri": "/", "headers": {"User-Agent": []}}, "status": "abc"}))[
            1
        ].ua
        == ""
    )
    assert parse_line('203.0.113.9 - - [99/Foo/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"')[1].ts is None


def test_gzip_is_found_by_content(tmp_path):
    path = tmp_path / "access.log.1"  # no .gz in the name
    path.write_bytes(gzip.compress(b"one\ntwo\n") + gzip.compress(b"three\n"))
    assert [line.strip() for line in read_lines(str(path), print)] == ["one", "two", "three"]


def test_truncated_gzip_gives_what_it_can(tmp_path):
    data = gzip.compress("\n".join(caddy(f"/{i}", ts=T0 + i) for i in range(3000)).encode())
    (tmp_path / "cut.gz").write_bytes(data[: len(data) // 2])
    warnings = []
    lines = list(read_lines(str(tmp_path / "cut.gz"), warnings.append))
    assert len(lines) > 100 and "ends early" in warnings[0]


@pytest.mark.parametrize("ts", ["1e999", "-1e999", "NaN", "Infinity"])
def test_time_that_is_not_a_number(ts):
    line = caddy(ts=0).replace('"ts": 0', f'"ts": {ts}')
    assert ts in line and parse_line(line)[1].ts is None


@pytest.mark.parametrize("size", [MAX_LINE, MAX_LINE + 1, 3 * MAX_LINE])
def test_very_long_lines_are_skipped(tmp_path, size):
    log = tmp_path / "a.log.gz"
    log.write_bytes(gzip.compress(b"first\n" + b"0" * size + b"\nlast\n" + b"0" * size))
    lines = list(read_lines(str(log), None))
    assert [lines[0], lines[2]] == ["first\n", "last\n"] and len(lines) == 4
    assert max(map(len, lines)) < 100
