"""Command line."""

from __future__ import annotations

import argparse
import contextlib
import glob
import ipaddress
import json
import os
import re
import shutil
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__, render_html, render_svg, render_text, sitemap
from .analyze import DEFAULT_MCP_PATH, Analyzer
from .net import Verifier
from .parse import parse_line, read_lines
from .registry import Registry, RegistryError

OK, NO_DATA, USAGE = 0, 1, 2
USUAL_PLACES = (
    "/var/log/caddy/*.log",
    "/var/log/nginx/*access*.log",
    "/var/log/apache2/*access*.log",
    "/var/log/httpd/*access*log",
)
EPILOG = """examples:
  notvisitors --demo                                  try it on the bundled demo log
  notvisitors access.log access.log.1.gz              terminal dashboard
  sudo cat /var/log/nginx/access.log | notvisitors -  read a log that needs root, without running this as root
  notvisitors access.log --sitemap https://example.com/sitemap.xml --verify-dns --html report.html
  notvisitors access.log --json | jq .mcp

exit codes: 0 report made, 1 no usable log lines, 2 bad option or unreadable file"""


class Fail(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="notvisitors",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EPILOG,
        description="Which hits in your web server log are people, AI agents, MCP probers, impostors or scanners. Runs offline.",
    )
    p.add_argument(
        "logs",
        nargs="*",
        metavar="LOG",
        help="log files, plain or gzip; '-' reads standard input. Caddy JSON, nginx or Apache combined, Cloudflare Logpush",
    )
    p.add_argument("--demo", action="store_true", help="use the bundled demo log (made-up traffic)")
    out = p.add_argument_group("output (the terminal dashboard is the default)")
    out.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    out.add_argument(
        "--json",
        nargs="?",
        const="-",
        metavar="FILE",
        help="write the report as JSON, to standard output if no file is given",
    )
    out.add_argument("--card", metavar="FILE", help="write a 1200x630 share card, .svg or .png")
    out.add_argument("--badge", metavar="FILE", help="write a README badge, .svg")
    out.add_argument(
        "--no-color", action="store_true", help="plain text (also when NO_COLOR is set or output is not a terminal)"
    )
    out.add_argument("-q", "--quiet", action="store_true", help="no dashboard, only the files asked for")
    what = p.add_argument_group("what to look at")
    what.add_argument(
        "--since",
        metavar="WHEN",
        help="7d, 24h or a date like 2026-12-01; 7d counts back from the last line of the log",
    )
    what.add_argument("--host", help="only this Host, for a log shared by several sites")
    what.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="IP",
        help="leave out an address or network, such as your own (repeatable; @FILE reads one per line)",
    )
    what.add_argument("--sitemap", metavar="URL|FILE", help="show how much of the sitemap each bot has read")
    what.add_argument(
        "--mcp-path",
        default=DEFAULT_MCP_PATH,
        metavar="REGEX",
        help="path of your MCP endpoint (default: any path ending in /mcp or /sse)",
    )
    what.add_argument("--site", default="", metavar="NAME", help="name to show in reports (default: the busiest host)")
    check = p.add_argument_group("is that bot real?")
    check.add_argument(
        "--verify-dns",
        action="store_true",
        help="look up bots by reverse DNS and download the vendors' current address ranges. Without this, nothing leaves your computer",
    )
    check.add_argument("--no-cache", action="store_true", help="do not read or write ~/.cache/notvisitors")
    check.add_argument("--ranges", metavar="FILE", help="extra address ranges, JSON {set name: [networks]}")
    check.add_argument("--registry", metavar="FILE", help="extra agents, JSON list in the format of agents.json")
    p.add_argument("--version", action="version", version=f"notvisitors {__version__}")
    return p


def _since(text: str) -> tuple[float | None, float | None]:
    """(seconds back from the end of the log, absolute time)"""
    m = re.fullmatch(r"(\d+)\s*([hdw])", text.strip().lower())
    if m:
        return int(m[1]) * {"h": 3600, "d": 86400, "w": 604800}[m[2]], None
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise Fail(USAGE, f"--since {text!r}: use 7d, 24h, 2w or a date like 2026-12-01") from None
    return None, (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def _exclusions(items: list[str]) -> list[str]:
    out = []
    for item in items:
        lines = [item]
        if item.startswith("@"):
            try:
                lines = [line.split("#")[0].strip() for line in Path(item[1:]).read_text("utf-8").splitlines()]
            except OSError as error:
                raise Fail(USAGE, f"--exclude {item}: {error.strerror}") from None
        for line in filter(None, lines):
            try:
                ipaddress.ip_network(line, strict=False)
            except ValueError:
                raise Fail(USAGE, f"--exclude: {line!r} is not an address or network") from None
            out.append(line)
    return out


def _load_json(path: str, option: str) -> Any:
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError) as error:
        raise Fail(USAGE, f"{option} {path}: {error}") from None


def _demo(name: str) -> Path:
    bundled = Path(str(resources.files(__package__).joinpath(f"data/{name}")))
    return bundled if bundled.exists() else Path(__file__).resolve().parents[2] / "examples" / name


def _newest(logs: list[str], warn: Any) -> float:
    """The time of the last line. Only needed for a relative --since."""
    newest = 0.0
    for log in logs:
        for line in read_lines(log, warn):
            found = parse_line(line)
            if found and found[1].ts:
                newest = max(newest, found[1].ts)
    return newest


def _write(path: str, text: str) -> None:
    try:
        Path(path).write_text(text, "utf-8")
    except OSError as error:
        raise Fail(USAGE, f"cannot write {path}: {error.strerror}") from None


def _hint() -> str:
    found = [f for pattern in USUAL_PLACES for f in sorted(glob.glob(pattern))][:5]
    text = "which log? For example: notvisitors /var/log/nginx/access.log, or notvisitors --demo"
    return text + ("\nfound here: " + ", ".join(found) if found else "")


def run(args: argparse.Namespace) -> int:
    def say(message: str) -> None:
        print(f"notvisitors: {message}", file=sys.stderr)

    logs = list(args.logs)
    ranges = _load_json(args.ranges, "--ranges") if args.ranges else {}
    if args.demo:
        if logs:
            raise Fail(USAGE, "--demo brings its own log; leave out the file names")
        logs = [str(_demo("demo-caddy.jsonl"))]
        ranges = ranges or _load_json(str(_demo("demo-ranges.json")), "--demo")
        args.sitemap = args.sitemap or str(_demo("demo-sitemap.xml"))
    if not logs:
        raise Fail(USAGE, _hint())
    if logs.count("-") > 1:
        raise Fail(USAGE, "'-' can be used once")
    try:
        re.compile(args.mcp_path)
        registry = Registry.load(_load_json(args.registry, "--registry") if args.registry else None)
        verifier = Verifier(args.verify_dns, ranges, use_cache=not args.no_cache)
        for values in ranges.values():
            [ipaddress.ip_network(v, strict=False) for v in values]
    except re.error as error:
        raise Fail(USAGE, f"--mcp-path: {error}") from None
    except RegistryError as error:
        raise Fail(USAGE, f"--registry: {error}") from None
    except (AttributeError, TypeError, ValueError) as error:
        raise Fail(USAGE, f"--ranges: {error}") from None
    exclude = _exclusions(args.exclude)
    try:
        pages = sitemap.load(args.sitemap) if args.sitemap else None
    except sitemap.SitemapError as error:
        raise Fail(USAGE, str(error)) from None

    since = None
    if args.since:
        back, since = _since(args.since)
        if back:
            # A pipe can be read only once, so there the clock has to do.
            since = (time.time() if "-" in logs else _newest(logs, lambda _: None)) - back

    analyzer = Analyzer(registry, args.mcp_path, exclude, args.host or "", since)
    formats: Counter[str] = Counter()
    lines = unread = 0
    warnings: list[str] = []
    for log in logs:
        for line in read_lines(log, warnings.append):
            if not line.strip():
                continue
            lines += 1
            found = parse_line(line)
            if found is None:
                unread += 1
                continue
            formats[found[0]] += 1
            analyzer.add(found[1])
    for warning in warnings:
        say(warning)
    if not lines:
        raise Fail(NO_DATA, "the log is empty")
    if not formats:
        raise Fail(
            NO_DATA,
            f"none of the {lines:,} lines look like Caddy JSON, nginx or Apache combined, or Cloudflare Logpush",
        )
    if not analyzer.requests:
        raise Fail(NO_DATA, "no request is left after --host, --since and --exclude")
    source = {
        "files": len(logs),
        "lines": lines,
        "unreadable_lines": unread,
        "log_formats": dict(formats),
        "demo": args.demo,
    }
    report = analyzer.report(verifier, pages, args.site or ("demo.example" if args.demo else ""), source)
    if unread:
        report["notes"].append(f"{unread:,} of {lines:,} lines were not readable and were skipped.")

    if args.html:
        _write(args.html, render_html.render(report))
    if args.card:
        svg = render_svg.card(report)
        if args.card.lower().endswith(".png"):
            try:
                render_svg.write_png(svg, Path(args.card))
            except render_svg.RenderError as error:
                raise Fail(USAGE, str(error)) from None
        else:
            _write(args.card, svg)
    if args.badge:
        _write(args.badge, render_svg.badge(report))
    if args.json:
        text = json.dumps(report, indent=1, ensure_ascii=False) + "\n"
        if args.json == "-":
            sys.stdout.write(text)
            return OK
        _write(args.json, text)
    if not args.quiet:
        color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
        print(
            render_text.render(
                report,
                color or bool(os.environ.get("FORCE_COLOR")),
                min(110, shutil.get_terminal_size((100, 24)).columns),
            )
        )
    for path in filter(None, (args.html, args.card, args.badge, args.json)):
        say(f"wrote {path}")
    return OK


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    with contextlib.suppress(AttributeError, ValueError):  # Windows consoles default to a legacy code page
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    try:
        return run(args)
    except Fail as error:
        print(f"notvisitors: {error}", file=sys.stderr)
        return error.code
    except PermissionError as error:
        print(
            f"notvisitors: no permission to read {error.filename}. Try: sudo cat {error.filename} | notvisitors -",
            file=sys.stderr,
        )
        return USAGE
    except OSError as error:
        if isinstance(error, BrokenPipeError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return OK
        print(f"notvisitors: {error.filename or ''}: {error.strerror or error}", file=sys.stderr)
        return USAGE
