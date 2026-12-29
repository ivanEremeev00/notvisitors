#!/usr/bin/env python3
"""Write docs/report.schema.json from the demo report. Every key is required and no other key is allowed.

Run after adding a field: python3 scripts/make_schema.py
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from notvisitors.cli import main  # noqa: E402

NULLABLE = {"start", "end", "last_seen", "sitemap_covered", "sitemap_pct", "est_tokens_avoidable", "sitemap"}
OPEN = {"log_formats": "integer", "check": "integer"}  # keys depend on the log


def describe(value, name=""):
    if name in OPEN:
        return {"type": "object", "additionalProperties": {"type": OPEN[name]}}
    if isinstance(value, dict):
        out = {
            "type": "object",
            "required": sorted(value),
            "additionalProperties": False,
            "properties": {k: describe(v, k) for k, v in value.items()},
        }
    elif isinstance(value, list):
        out = {"type": "array"}
        if value:
            out["items"] = describe(value[0])
        elif name in ("notes", "unread_examples"):
            out["items"] = {"type": "string"}
    else:
        kinds = {bool: "boolean", int: "integer", float: "number", str: "string", type(None): "null"}
        kind = "number" if name.endswith("_pct") or name == "days" else kinds[type(value)]
        out = {"type": kind}
    if name in NULLABLE and out.get("type") != "null":
        out["type"] = [out["type"], "null"]
    return out


target = ROOT / "docs/report.schema.json"
temporary = ROOT / "docs/.demo.json"
main(["--demo", "-q", "--json", str(temporary)])
report = json.loads(temporary.read_text())
temporary.unlink()
schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "notvisitors report", **describe(report)}
schema["properties"]["schema_version"] = {"const": report["schema_version"]}
target.write_text(json.dumps(schema, indent=1) + "\n")
