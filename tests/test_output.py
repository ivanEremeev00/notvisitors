from __future__ import annotations

import gzip
import io
import json
import random
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import jsonschema
import pytest
from conftest import CHROME, CLAUDEBOT, GOOGLEBOT, GPTBOT, T0, caddy

from notvisitors import __version__
from notvisitors.cli import main
from notvisitors.text import clean

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples/demo-caddy.jsonl"
SCHEMA = json.loads((ROOT / "docs/report.schema.json").read_text())
EVIL = '</style><script>alert(1)</script>"><img src=x onerror=alert(1)>\x1b[31m\x1b]0;pwn\x07\u202e'


def nasty_log(target: Path) -> list[str]:
    """Addresses everywhere a log can carry them: the client, User-Agents, paths, queries, referrers and hosts."""
    rnd = random.Random(5)
    v4 = [f"{rnd.randint(11, 99)}.{rnd.randint(1, 255)}.{rnd.randint(1, 255)}.{rnd.randint(1, 255)}" for _ in range(60)]
    v6 = [f"2001:db8:{i}:{rnd.randint(4096, 65535):x}::{rnd.randint(4096, 65535):x}" for i in range(1, 10)]
    lines = []
    uas = [
        CHROME,
        GPTBOT,
        CLAUDEBOT,
        GOOGLEBOT,
        "node",
        "",
        "x-probe/1.0 (+https://{ip}.nip.io)",
        "{ip}",
        "scan-{ip}-bot/1 (me.person@mail.example)",
        f"evil{EVIL}bot/1",
        "probe-{ip}-9000",
        "ip{ip}",
        "a-very-long-product-name-that-runs-into-the-cut-of-60-{ip}-check/1",
        "probe-{dashed}.sslip.io",
    ]
    for i, ip in enumerate(v4 + v6):
        ua = uas[i % len(uas)].replace("{ip}", ip).replace("{dashed}", re.sub("[.:]", "-", ip))
        encoded = ip.replace(".", "%2E").replace(":", "%253A")
        for path in (
            "/",
            f"/u/{ip}/?token={ip}",
            "/a.css",
            f"/who/person{i}@mail.example",
            f"/.env/{ip}",
            f"/{EVIL}",
            f"/peer/{ip}_51820",
            f"/ip/{encoded}",
            f"/cb%3Femail=me%2540mail.example&token={encoded}",
        ):
            lines.append(
                caddy(
                    path,
                    ua=ua,
                    ip=ip,
                    ts=T0 + i * 7000,
                    headers={"Referer": f"http://{ip}/x"},
                    host=ip if i % 2 else "site.example",
                )
            )
        lines.append(caddy("/mcp", ua=ua, ip=ip, ts=T0 + i * 7000, method="POST"))
        lines.append(caddy("/mcp", ua=ua, ip=ip, ts=T0 + i * 7000 + 90000, method="POST"))
    target.write_text("\n".join(lines))
    return v4 + v6


def test_no_address_leaves_in_any_output(tmp_path, capsys):
    addresses = nasty_log(tmp_path / "203.0.113.77-access.log")
    outputs = {name: tmp_path / name for name in ("r.html", "r.json", "c.svg", "b.svg")}
    assert (
        main(
            [
                str(tmp_path / "203.0.113.77-access.log"),
                "--html",
                str(outputs["r.html"]),
                "--json",
                str(outputs["r.json"]),
                "--card",
                str(outputs["c.svg"]),
                "--badge",
                str(outputs["b.svg"]),
            ]
        )
        == 0
    )
    texts = {name: p.read_text() for name, p in outputs.items()} | {"terminal": capsys.readouterr().out}
    for name, text in texts.items():
        for ip in addresses:
            assert ip not in text, f"{ip} in {name}"
            assert re.sub("[.:]", "-", ip) not in text, f"{ip} with dashes in {name}"
            assert ip.rpartition("." if "." in ip else ":")[0] not in text, f"part of {ip} in {name}"
        assert not re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text), name
        assert "mail.example" not in text and "token=" not in text and "%2E" not in text, name
        assert "\x07" not in text and "\u202e" not in text and "\x1b" not in text, name


def test_log_text_cannot_inject_markup(tmp_path, capsys):
    nasty_log(tmp_path / "a.log")
    main(
        [str(tmp_path / "a.log"), "--html", str(tmp_path / "r.html"), "--card", str(tmp_path / "c.svg"), "--site", EVIL]
    )
    tags: list[tuple[str, list]] = []

    class Tags(HTMLParser):
        def handle_starttag(self, tag, attrs):
            tags.append((tag, attrs))

    page = (tmp_path / "r.html").read_text()
    Tags().feed(page)
    assert not {t for t, _ in tags} & {"script", "img", "iframe", "link", "object", "form"}
    assert not [a for _, attrs in tags for a, _ in attrs if a.startswith("on")]
    ET.parse(tmp_path / "c.svg")


def test_html_is_self_contained(tmp_path):
    assert main(["--demo", "-q", "--html", str(tmp_path / "r.html")]) == 0
    page = (tmp_path / "r.html").read_text()
    assert "default-src 'none'" in page and "<script" not in page and "url(" not in page and "@import" not in page
    assert set(re.findall(r'(?:src|href)="([^"]+)"', page)) == {
        "https://github.com/ivanEremeev00/notvisitors",
        "https://tgharbor.fyi/",
    }
    assert "prefers-color-scheme:dark" in page
    assert len(page) < 200_000


def test_demo_matches_the_schema_and_tells_the_story(capsys):
    assert main(["--demo", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    jsonschema.validate(report, SCHEMA)
    assert report["tool"] == {"name": "notvisitors", "version": __version__}
    assert all(c["requests"] for c in report["categories"]), "the demo shows every category"
    assert report["mcp"]["probers"]["unique_ips"] > report["mcp"]["unique_ips"] / 2
    assert report["input"]["unreadable_lines"] == 0 and report["notes"] == []


def test_schema_fits_other_logs(tmp_path, capsys):
    nasty_log(tmp_path / "a.log")
    (tmp_path / "b.log").write_text('203.0.113.9 - - [20/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"\n')
    for name in ("a.log", "b.log"):
        assert main([str(tmp_path / name), "--json"]) == 0
        jsonschema.validate(json.loads(capsys.readouterr().out), SCHEMA)


def test_demo_has_only_documentation_addresses():
    """RFC 5737 and RFC 3849 addresses belong to nobody."""
    text = DEMO.read_text()
    for line in text.splitlines():
        assert re.match(
            r"^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)", json.loads(line)["request"]["client_ip"]
        )
    found = {
        m
        for m in re.findall(r"(?<![\d./])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text)
        if not m.startswith(("192.0.2.", "198.51.100.", "203.0.113."))
    }
    assert found == set(), found


def test_demo_is_reproducible(tmp_path):
    shutil.copytree(ROOT / "scripts", tmp_path / "scripts")
    subprocess.run([sys.executable, str(tmp_path / "scripts/make_demo.py")], check=True, capture_output=True)
    for name in ("demo-caddy.jsonl", "demo-sitemap.xml", "demo-ranges.json"):
        assert (tmp_path / "examples" / name).read_bytes() == (ROOT / "examples" / name).read_bytes(), name


def test_card_and_badge(tmp_path, capsys):
    assert main(["--demo", "-q", "--card", str(tmp_path / "c.svg"), "--badge", str(tmp_path / "b.svg")]) == 0
    card = ET.parse(tmp_path / "c.svg").getroot()
    assert (card.get("width"), card.get("height")) == ("1200", "630")
    assert re.search(r"AI assistant reads: \d+/wk", (tmp_path / "b.svg").read_text())
    ET.parse(tmp_path / "b.svg")
    assert capsys.readouterr().out == ""


def test_badge_does_not_call_two_days_a_week(tmp_path):
    ua = "Mozilla/5.0 (compatible; ChatGPT-User/1.0)"
    (tmp_path / "a.log").write_text("\n".join(caddy("/", ua=ua, ts=T0 + i * 40000) for i in range(5)))
    main([str(tmp_path / "a.log"), "-q", "--badge", str(tmp_path / "b.svg")])
    assert "AI assistant reads: 5 in 2d" in (tmp_path / "b.svg").read_text()


def test_png_without_a_rasteriser(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("shutil.which", lambda _: None)
    assert main(["--demo", "-q", "--card", str(tmp_path / "c.png")]) == 2
    assert "rsvg-convert" in capsys.readouterr().err


def test_terminal(capsys, monkeypatch):
    assert main(["--demo"]) == 0
    plain = capsys.readouterr().out
    assert "\x1b" not in plain and "addresses called your MCP server" in plain and "Impostors" in plain
    assert max(map(len, plain.splitlines())) <= 118
    monkeypatch.setenv("FORCE_COLOR", "1")
    main(["--demo"])
    colored = capsys.readouterr().out
    assert re.sub(r"\x1b\[[\d;]*m", "", colored) == plain


@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        ([], 2, "which log?"),
        (["missing.log"], 2, "No such file"),
        (["."], 2, ""),
        (["empty.log"], 1, "empty"),
        (["noise.log"], 1, "none of the 2 lines"),
        (["good.log", "--host", "nope.example"], 1, "no request is left"),
        (["good.log", "--since", "yesterday"], 2, "--since"),
        (["good.log", "--exclude", "999.1.1.1"], 2, "not an address"),
        (["good.log", "--exclude", "@nofile"], 2, "@nofile"),
        (["good.log", "--sitemap", "nofile.xml"], 2, "sitemap"),
        (["good.log", "--mcp-path", "("], 2, "--mcp-path"),
        (["good.log", "--registry", "noise.log"], 2, "--registry"),
        (["good.log", "--ranges", "badranges.json"], 2, "--ranges"),
        (["good.log", "--html", "no/such/dir/x.html"], 2, "cannot write"),
        (["good.log", "--demo"], 2, "--demo"),
        (["-", "-"], 2, "once"),
        (["good.log"], 0, ""),
        (["good.log", "--exclude", "@own.txt", "--since", "2026-01-01"], 0, ""),
        (["good.log", "noise.log"], 0, ""),
    ],
)
def test_exit_codes(tmp_path, monkeypatch, capsys, args, code, message):
    monkeypatch.chdir(tmp_path)
    Path("empty.log").write_text("\n\n")
    Path("noise.log").write_text("hello\nworld\n")
    Path("good.log").write_text(caddy() + "\n" + caddy("/x"))
    Path("own.txt").write_text("# home\n198.51.100.0/24  # office\n\n")
    Path("badranges.json").write_text('{"openai-gptbot": ["nonsense"]}')
    assert main(args) == code
    captured = capsys.readouterr()
    assert message in captured.err
    assert "Traceback" not in captured.err


def test_unknown_option_and_version(capsys):
    for args, code in ((["--nope"], 2), (["--version"], 0), (["--help"], 0)):
        with pytest.raises(SystemExit) as stop:
            main(args)
        assert stop.value.code == code


def test_permission_hint(monkeypatch, capsys):
    real = Path.open

    def guarded(self, *args, **kwargs):
        if self.suffix == ".log":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded)
    assert main(["/var/log/x.log"]) == 2
    assert "sudo cat /var/log/x.log | notvisitors -" in capsys.readouterr().err


def test_since_is_relative_to_the_log(tmp_path, capsys):
    (tmp_path / "a.log").write_text("\n".join(caddy(ts=T0 + d * 86400) for d in range(10)))
    assert main([str(tmp_path / "a.log"), "--since", "3d", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["totals"]["requests"] == 4


def test_stdin_with_gzip(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", type("S", (), {"buffer": io.BytesIO(gzip.compress(caddy().encode()))})())
    assert main(["-", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["totals"]["requests"] == 1


def test_mixed_formats_and_noise(tmp_path, capsys):
    cloudflare = json.dumps(
        {"ClientIP": "203.0.113.1", "ClientRequestURI": "/", "EdgeResponseStatus": 200, "EdgeStartTimestamp": T0}
    )
    apache = '203.0.113.9 - - [20/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "x"'
    (tmp_path / "a.log").write_bytes(
        "\n".join([caddy(), cloudflare, apache, "noise", '{"cut":']).encode() + b"\n\xff\xfe\x00bad\n"
    )
    assert main([str(tmp_path / "a.log"), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["input"]["log_formats"] == {"Caddy JSON": 1, "Cloudflare Logpush": 1, "nginx / Apache combined": 1}
    assert report["input"]["unreadable_lines"] == 3


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ainet-probe (+https://ainet.203.0.113.34.nip.io)", "ainet-probe (+https://ainet.[ip].nip.io)"),
        ("ec2-203-0-113-78.compute", "ec2-[ip].compute"),
        ("/u/2001:db8:60:12ce::1/x", "/u/[ip]/x"),
        ("::1", "[ip]"),
        ("::ffff:203.0.113.4", "[ip]"),
        ("/docs/v1.2.3/", "/docs/v1.2.3/"),
        ("/2026-12-29/news", "/2026-12-29/news"),
        ("12:30:45", "[ip]"),
        ("a@b.example", "[email]"),
        ("a%40b.example", "[email]"),
        ("a\x1b[31mb", "a [31mb"),
        ("x" * 200, "x" * 119 + "…"),
        ("/a:b", "/a:b"),
        ("probe-203.0.113.78-9000", "probe-[ip]-9000"),
        ("/peer/203.0.113.77_51820", "/peer/[ip]_51820"),
        ("203.0.113.77-8080", "[ip]-8080"),
        ("203.0.113.77.1234", "[ip].1234"),
        ("ec2-203-0-113-78-9000", "ec2-[ip]-9000"),
        ("x.1.203.0.113.77.nip.io", "x.[ip].nip.io"),
        ("/ip/203%2E0%2E113%2E77", "/ip/[ip]"),
        ("/ip/203%252E0%252E113%252E77", "/ip/[ip]"),
        ("/ip/203%25252E0%25252E113%25252E77", "/ip/[ip]"),
        ("/cb%3Femail=me%2540mail.example&token=SECRET", "/cb"),
        ("/cb%253Ftoken=SECRET", "/cb"),
        ("/cb?token=SECRET", "/cb"),
        ("me%40mail%2Eexample", "[email]"),
        ("/%1B%5B31mred%0A", "/ [31mred"),
        ("2001-db8-1-2--77.sslip.io", "[ip].sslip.io"),
        ("probe-2001-db8-1-2--77-bot", "probe-[ip]-bot"),
        ("probe-2001-db8-1-2-3-4-5-6-9000", "probe-[ip]-9000"),
        ("ip2001:db8:1:2::77", "ip[ip]"),
        ("2001:db8:1:2::77x", "[ip]x"),
        ("2001%3Adb8%3A%3A77", "[ip]"),
        ("a" * 1995 + "203.0.113.77", "a" * 119 + "…"),
        ("me@mail.example " * 124 + "a/203.0.113.77", "[email] " * 14 + "[email]…"),
        # What must stay readable:
        ("/2026-12-29-10-15-30/", "/2026-12-29-10-15-30/"),
        ("/2026-12-29--notes", "/2026-12-29--notes"),
        ("Chrome/138.0.7204.98", "Chrome/138.0.7204.98"),
        ("pkg-1.2.3-4", "pkg-1.2.3-4"),
        ("std::string", "std::string"),
        ("2b1f8a3c-4c19-4a24-a922-54ea74e62d32", "2b1f8a3c-4c19-4a24-a922-54ea74e62d32"),
        ("/caf%C3%A9/100%", "/café/100%"),
    ],
)
def test_clean(text, expected):
    assert clean(text) == expected


def test_audit_cases_end_to_end(tmp_path, capsys):
    ip = "203.0.113.77"
    lines = [caddy("/mcp", ua=f"probe-{ip}-9000", ip=ip, method="POST"), caddy("/", ua=f"{'p' * 50}{ip}-bot", ip=ip)]
    for path in (f"/peer/{ip}_51820", "/ip/203%2E0%2E113%2E77", "/cb%3Femail=me%2540mail.example&token=SECRET"):
        lines += [caddy(path, ip=ip), caddy(path, ip=ip, ua=GPTBOT), caddy(f"/.env{path}", ip="203.0.113.78", ua="x")]
    (tmp_path / "a.log").write_text("\n".join(lines))
    assert main([str(tmp_path / "a.log"), "--html", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json")]) == 0
    texts = ((tmp_path / "r.html").read_text(), (tmp_path / "r.json").read_text(), capsys.readouterr().out)
    for text in texts:
        assert "probe-[ip]-9000" in text
        assert not re.search(r"203(\.|%2E)0|mail\.example|SECRET", text)
    assert "/peer/[ip]_51820" in texts[0] and "/ip/[ip]" in texts[1]


@pytest.mark.parametrize(
    "ua", ["@" * 7900, "a@" * 3950, "a" * 7900, "Mozilla/5.0 (" + "compatible;" * 700, "1." * 3950]
)
def test_hostile_user_agent_is_fast(tmp_path, ua):
    """A visitor chooses the User-Agent. One of these used to keep the tool busy for minutes."""
    line = f'203.0.113.9 - - [20/Dec/2026:12:00:00 +0000] "GET /{ua} HTTP/1.1" 200 5 "{ua}" "{ua}"\n'
    (tmp_path / "a.log").write_text(line)
    start = time.perf_counter()
    assert main([str(tmp_path / "a.log"), "-q", "--html", str(tmp_path / "r.html")]) == 0
    assert time.perf_counter() - start < 1


def test_headline_does_not_call_a_count_of_addresses_users(capsys):
    assert main(["--demo"]) == 0
    text = capsys.readouterr().out
    assert "did not say what they are, and" in text and "at most" not in text.lower()
