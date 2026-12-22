"""Step 2.2 - run every parser, map hosts to GRC asset_ids, validate, keep a dead-letter list.

validate_event() checks the unified schema without extra libraries (required fields,
no unknown fields, allowed source_type, UTC timestamp, MITRE id format).
"""
import json
import re
from pathlib import Path

from pipeline.parsers import PARSERS

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "event.schema.json").read_text(encoding="utf-8"))
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_MITRE = re.compile(SCHEMA["properties"]["mitre_hint"]["pattern"])


def load_asset_map(assets_path):
    """hostname / short hostname / ip -> asset_id, from GRC asset profiles (API-01 mock)."""
    mapping = {}
    for a in json.loads(Path(assets_path).read_text(encoding="utf-8")):
        host = a["hostname"].lower()
        mapping[host] = a["asset_id"]
        mapping[host.split(".")[0]] = a["asset_id"]
        mapping[a["ip_or_url"]] = a["asset_id"]
    return mapping


def validate_event(event):
    """Return a list of problems (empty list = valid)."""
    problems = [f"missing {f}" for f in SCHEMA["required"] if not event.get(f)]
    problems += [f"unknown field {k}" for k in event if k not in SCHEMA["properties"]]
    if event.get("source_type") not in SCHEMA["properties"]["source_type"]["enum"]:
        problems.append("bad source_type")
    if event.get("timestamp_utc") and not _TS.match(event["timestamp_utc"]):
        problems.append("timestamp not UTC ISO 8601 (...Z)")
    if event.get("mitre_hint") and not _MITRE.match(event["mitre_hint"]):
        problems.append("bad mitre_hint")
    return problems


def normalize_dir(raw_dir, assets_path=None):
    """Parse all known files in raw_dir. Returns (events sorted by time, dead_letter)."""
    asset_map = load_asset_map(assets_path) if assets_path else {}
    events, dead = [], []
    for name, parser in PARSERS.items():
        path = Path(raw_dir) / name
        if not path.exists():
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                ev = parser(line)
            except Exception as exc:  # a broken line must never stop the pipeline
                ev, reason = None, f"parser error: {exc}"
            else:
                reason = "not understood by parser"
            if ev is None:
                dead.append({"file": name, "line": n, "reason": reason, "raw_log": line})
                continue
            ev["event_id"] = "pending"  # final id given after sorting by time
            ev["host_id"] = asset_map.get(ev["host_id"].lower(), ev["host_id"])
            problems = validate_event(ev)
            if problems:
                dead.append({"file": name, "line": n, "reason": "; ".join(problems), "raw_log": line})
                continue
            events.append(ev)
    events.sort(key=lambda e: e["timestamp_utc"])
    for i, ev in enumerate(events, 1):
        ev["event_id"] = f"evt-{i:06d}"
    return events, dead
