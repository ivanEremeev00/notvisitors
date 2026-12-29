"""Read access logs. Every line becomes a Hit, or None when the line is not a request we understand."""

from __future__ import annotations

import gzip
import io
import json
import math
import re
import sys
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, BinaryIO

from .net import forwarded_client

CADDY = "Caddy JSON"
COMBINED = "nginx / Apache combined"
CLOUDFLARE = "Cloudflare Logpush"
TOO_LONG = b"(line too long)"
MAX_LINE = 1 << 20  # real lines are a few KB; a small gzip file can hold one line of gigabytes


@dataclass(slots=True)
class Hit:
    ts: float | None
    ip: str
    method: str
    host: str
    path: str
    query: str
    status: int
    size: int
    ua: str
    referer: str = ""
    accept: str = ""
    ctype: str = ""
    compressed: bool = False


# --- combined / common / extended -------------------------------------------------------------

_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_COMBINED = re.compile(
    r"^(?:(?P<vhost>[A-Za-z0-9._\-\[\]:]+) )?"  # Apache vhost_combined puts host:port first
    r"(?P<ip>[0-9A-Fa-f:.]+) \S+ (?P<user>.*?) \[(?P<time>[^\]]+)\] "
    rf"{_QUOTED} (?P<status>\d{{3}}) (?P<size>\d+|-)"
    rf"(?: {_QUOTED} {_QUOTED}(?P<rest>.*))?\s*$"
)
_REST_QUOTED = re.compile(_QUOTED)
_HEX_ESCAPE = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
_MONTHS = {
    m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)
}


def _unescape(text: str) -> str:
    if "\\" not in text:
        return text
    text = _HEX_ESCAPE.sub(lambda m: bytes.fromhex(m[0].replace("\\x", "")).decode("utf-8", "replace"), text)
    return text.replace('\\"', '"').replace("\\\\", "\\")


@lru_cache(maxsize=4096)
def _clf_time(text: str) -> float | None:
    """'10/Oct/2026:13:55:36 +0200' without strptime, which depends on the locale."""
    match = re.match(r"(\d{1,2})/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d)(?: ([+-])(\d\d)(\d\d))?", text)
    if not match or match[2] not in _MONTHS:
        return None
    try:
        when = datetime(
            int(match[3]),
            _MONTHS[match[2]],
            int(match[1]),
            int(match[4]),
            int(match[5]),
            int(match[6]),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    offset = (int(match[8]) * 3600 + int(match[9]) * 60) if match[7] else 0
    return when.timestamp() - (offset if match[7] != "-" else -offset)


def _parse_combined(line: str) -> Hit | None:
    m = _COMBINED.match(line)
    if not m:
        return None
    request = _unescape(m[5])
    parts = request.split(" ")
    if len(parts) >= 2 and parts[0].isalpha():
        method, target = parts[0].upper(), parts[1]
    else:  # TLS bytes on a plain port, an empty request and other noise
        method, target = "", request
    path, _, query = target.partition("?")
    path, host = _strip_origin(path)
    referer = _unescape(m[8] or "")
    ip = m["ip"]
    forwarded = [q for q in _REST_QUOTED.findall(m["rest"] or "") if q != "-"]
    if forwarded:
        ip = forwarded_client(ip, "", forwarded[0])
    vhost = m["vhost"] or ""
    return Hit(
        ts=_clf_time(m["time"]),
        ip=ip,
        method=method,
        host=(_bare_host(vhost) if vhost else host),
        path=path or "/",
        query=query,
        status=int(m["status"]),
        size=int(m["size"]) if m["size"] != "-" else 0,
        ua="" if m[9] in (None, "-") else _unescape(m[9]),
        referer="" if referer == "-" else referer,
    )


# --- JSON formats ------------------------------------------------------------------------------


def _iso_time(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if not math.isfinite(number):  # Python reads NaN and 1e999 in JSON
            return None
        while abs(number) > 1e11:  # milli-, micro- or nanoseconds
            number /= 1000
        return number
    text = str(value).strip()
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return _iso_time(float(text))
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00").replace("/", "-"))
    except ValueError:
        return None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def _header(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    value = headers.get(name)
    if value is None:
        low = name.lower()
        value = next((v for k, v in headers.items() if k.lower() == low), None)
    if isinstance(value, list):
        value = value[0] if value else ""
    return value if isinstance(value, str) else ""


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


def _parse_caddy(rec: dict[str, Any]) -> Hit | None:
    req = rec.get("request")
    if not isinstance(req, dict) or "uri" not in req:
        return None
    headers = req.get("headers")
    answer = rec.get("resp_headers")
    path, _, query = str(req["uri"]).partition("?")
    peer = str(req.get("client_ip") or req.get("remote_ip") or req.get("remote_addr") or "")
    return Hit(
        ts=_iso_time(rec.get("ts")),
        ip=forwarded_client(peer, _header(headers, "Cf-Connecting-Ip"), _header(headers, "X-Forwarded-For")),
        method=str(req.get("method") or "").upper(),
        host=_bare_host(str(req.get("host") or "")),
        path=path or "/",
        query=query,
        status=_int(rec.get("status")),
        size=_int(rec.get("size")),
        ua=_header(headers, "User-Agent"),
        referer=_header(headers, "Referer"),
        accept=_header(headers, "Accept"),
        ctype=_header(answer, "Content-Type").lower(),
        compressed=bool(_header(answer, "Content-Encoding")),
    )


def _parse_cloudflare(rec: dict[str, Any]) -> Hit | None:
    uri = rec.get("ClientRequestURI") or rec.get("ClientRequestPath")
    if not uri or "ClientIP" not in rec:
        return None
    path, _, query = str(uri).partition("?")
    accept = rec.get("RequestHeaders")
    return Hit(
        ts=_iso_time(rec.get("EdgeStartTimestamp") or rec.get("EdgeEndTimestamp")),
        ip=str(rec["ClientIP"]),
        method=str(rec.get("ClientRequestMethod") or "").upper(),
        host=_bare_host(str(rec.get("ClientRequestHost") or "")),
        path=path or "/",
        query=query,
        status=_int(rec.get("EdgeResponseStatus")),
        size=_int(rec.get("EdgeResponseBodyBytes") or rec.get("EdgeResponseBytes")),
        ua=str(rec.get("ClientRequestUserAgent") or ""),
        referer=str(rec.get("ClientRequestReferer") or ""),
        accept=_header(accept, "Accept"),
        ctype=str(rec.get("EdgeResponseContentType") or "").lower(),
        compressed=(rec.get("EdgeResponseCompressionRatio") or 0) not in (0, 1),
    )


# --- public API ---------------------------------------------------------------------------------


def _bare_host(host: str) -> str:
    host = host.lower().rstrip(".")
    return re.sub(r":\d+$", "", host)


def _strip_origin(target: str) -> tuple[str, str]:
    """'GET http://host/path' (proxy probes) -> path and host."""
    m = re.match(r"https?://([^/]*)(/.*)?$", target, re.I)
    return (m[2] or "/", _bare_host(m[1])) if m else (target, "")


def parse_line(line: str) -> tuple[str, Hit] | None:
    line = line.strip().lstrip("\ufeff")
    if not line:
        return None
    if line[0] != "{":
        hit = _parse_combined(line)
        return (COMBINED, hit) if hit else None
    try:
        rec = json.loads(line)
        if "request" in rec:
            hit, name = _parse_caddy(rec), CADDY
        else:
            hit, name = _parse_cloudflare(rec), CLOUDFLARE
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return None
    return (name, hit) if hit else None


def read_lines(source: str, warn: Any) -> Iterator[str]:
    """Lines of a file or of stdin ('-'). gzip is recognised by content, not by name."""
    raw: BinaryIO = sys.stdin.buffer if source == "-" else Path(source).open("rb")  # noqa: SIM115
    try:
        head = io.BufferedReader(raw) if not hasattr(raw, "peek") else raw  # type: ignore[arg-type]
        stream: Any = gzip.GzipFile(fileobj=head) if head.peek(2)[:2] == b"\x1f\x8b" else head
        try:
            while line := stream.readline(MAX_LINE):
                whole = line.endswith(b"\n") or len(line) < MAX_LINE
                while not whole:  # skip the rest; what is left of the line counts as unreadable
                    rest = stream.readline(MAX_LINE)
                    whole = rest.endswith(b"\n") or len(rest) < MAX_LINE
                    line = TOO_LONG
                yield line.decode("utf-8", "replace")
        except (EOFError, gzip.BadGzipFile, zlib.error):
            warn(f"{Path(source).name}: the gzip data ends early or is damaged; used what could be read")
    finally:
        if source != "-":
            raw.close()
