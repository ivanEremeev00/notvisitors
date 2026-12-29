#!/usr/bin/env python3
"""Rebuild the pictures in docs/ from the demo log: terminal.svg, card.svg, badge.svg and report.png (needs Chrome)."""

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
sys.path.insert(0, str(ROOT / "src"))

from notvisitors.cli import main  # noqa: E402

COLORS = {"99": "#a68af9", "36": "#2fb5a1", "172": "#dd8a3a", "167": "#e0786c", "71": "#8cc27f", "245": "#8c8478"}
CELL, LINE = 8.43, 20


def terminal(text: str, command: str) -> str:
    lines = [f"\x1b[2m$\x1b[0m {command}", *text.rstrip().split("\n")]
    width = max(len(re.sub(r"\x1b\[[\d;]*m", "", line)) for line in lines) * CELL + 48
    height = len(lines) * LINE + 44
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height}" viewBox="0 0 {width:.0f} {height}">',
        '<rect width="100%" height="100%" rx="12" fill="#171513"/>',
        '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'DejaVu Sans Mono\',monospace" font-size="14" fill="#f2eee6" xml:space="preserve">',
    ]
    for row, line in enumerate(lines):
        column, style = 0, ""
        for part in re.split(r"(\x1b\[[\d;]*m)", line):
            code = re.fullmatch(r"\x1b\[([\d;]*)m", part)
            if code:
                codes = code[1].split(";")
                style = ' font-weight="700"' if "1" in codes else ' fill="#a39b8f"' if codes == ["2"] else ""
                style += next((f' fill="{COLORS[c]}"' for c in codes if c in COLORS), "")
                continue
            # Place every word by itself, so a fallback font cannot shift the columns.
            for word in re.finditer(r"\S+(?: \S+)*", part):
                x, y = 24 + (column + word.start()) * CELL, 36 + row * LINE
                out.append(
                    f'<text x="{x:.1f}" y="{y}" textLength="{len(word[0]) * CELL:.1f}"{style}>{escape(word[0])}</text>'
                )
            column += len(part)
    return "\n".join([*out, "</g></svg>"]) + "\n"


def build() -> None:
    os.environ |= {"FORCE_COLOR": "1", "COLUMNS": "100"}
    screen = io.StringIO()
    with contextlib.redirect_stdout(screen):
        main(["--demo"])
    (DOCS / "terminal.svg").write_text(terminal(screen.getvalue(), "notvisitors --demo"))
    with tempfile.TemporaryDirectory() as folder:
        page = Path(folder) / "report.html"
        main(
            ["--demo", "-q", "--card", str(DOCS / "card.svg"), "--badge", str(DOCS / "badge.svg"), "--html", str(page)]
        )
        chrome = shutil.which("google-chrome") or shutil.which("chromium")
        if chrome:
            subprocess.run(
                [chrome, "--headless", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={folder}/profile",
                 "--window-size=1280,1130", f"--screenshot={DOCS / 'report.png'}", page.as_uri()],
                check=True, capture_output=True, timeout=60,
            )  # fmt: skip


if __name__ == "__main__":
    build()
