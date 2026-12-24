"""Step 2.9 - the Blue side of the integration with GRC and the Red Team (SRS M01-02, M01-03, M01-05).

API-01  load_assets        : GRC asset criticality, from a file or GET /api/v1/assets/profile
API-02  correlate          : which Red exercise run an incident belongs to (scoring only, after detection)
API-04  incident_record    : one incident with MTTD / MTTC / MTTR and containment status
        finding_record     : the virtual patch result for one Red finding
        send               : POST /api/v1/incidents (GRC can be sent the same incident twice safely)

The three times:
  MTTD = alert - attack start          (from the log timeline)
  MTTC = containment - alert received  (real response time, includes waiting for approval)
  MTTR = resolved - alert received     (until resolved it is the time elapsed so far)
"""
import json
import re
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from pipeline.labels import label_events

SHARED = Path(__file__).resolve().parents[2] / "shared"
ASSETS = SHARED / "mock" / "assets.json"
NO_EXERCISE = "00000000-0000-0000-0000-000000000000"  # a real incident outside any Red exercise
STRENGTH = ("isolate_host", "disable_account", "block_ip")  # strongest first
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # the lab, never via a proxy


def _schema(name):
    return json.loads((SHARED / "schemas" / name).read_text(encoding="utf-8"))


def schema_problems(record, name):
    """Small check of the parts of JSON Schema our shared contracts use."""
    schema = _schema(name)
    properties = schema["properties"]
    problems = [f"missing {k}" for k in schema["required"] if k not in record]
    problems += [f"unknown field {k}" for k in record if k not in properties]
    for key, value in record.items():
        rule = properties.get(key, {})
        if "enum" in rule and value not in rule["enum"]:
            problems.append(f"bad {key}: {value}")
        if "pattern" in rule and not re.search(rule["pattern"], str(value)):
            problems.append(f"bad {key}: {value}")
        if rule.get("type") == "integer" and (type(value) is not int or value < rule.get("minimum", value)):
            problems.append(f"bad {key}: {value}")
    return problems


def load_assets(source=ASSETS):
    """Asset profiles from a JSON file or from a GRC base URL."""
    if str(source).startswith("http"):
        url = str(source).rstrip("/") + "/api/v1/assets/profile"
        with _direct.open(url, timeout=5) as response:
            assets = json.load(response)
    else:
        assets = json.loads(Path(source).read_text(encoding="utf-8"))
    for asset in assets:
        problems = schema_problems(asset, "asset_profile.schema.json")
        if problems:
            raise ValueError(f"GRC asset profile does not match the contract: {', '.join(problems)}")
    return assets


def correlate(incidents, events, truth):
    """Add exercise_run_id and attack_start_utc to each incident. Detection has already finished (DEP-02)."""
    rows = label_events([dict(e) for e in events], truth)
    run_of = {r["event_id"]: r["exercise_run_id"] for r in rows if r["label"]}
    starts = {run["exercise_run_id"]: min(s["start"] for s in run["stages"]) for run in truth}
    for incident in incidents:
        hits = Counter(run_of[e] for e in incident["evidence_event_ids"] if e in run_of)
        run_id = hits.most_common(1)[0][0] if hits else None
        incident["exercise_run_id"] = run_id
        incident["attack_start_utc"] = starts.get(run_id)
    return incidents


def _time(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _seconds(start, end):
    return max(0, int((_time(end) - _time(start)).total_seconds()))


def now_text():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def actions_of(incident_id, actions):
    return [a for a in actions if incident_id in a.get("incidents", [])]


def incident_record(incident, actions, resolved_at=None, now=None):
    """One confirmed incident and what SOAR did about it, in the API-04 shape."""
    now = now or now_text()
    mine = actions_of(incident["incident_id"], actions)
    done = [a for a in mine if a["status"] in ("active", "expired")]
    pending = any(a["status"] == "pending_approval" for a in mine)
    received = min((a["history"][0]["at"] for a in mine), default=now)
    contained = max((a["executed_at"] for a in done), default=now)
    action = next((i for i in STRENGTH if any(a["intent"] == i for a in done)),
                  "none_pending_approval" if pending else "none")
    status = "mitigated" if resolved_at else "pending_approval" if pending else "contained" if done else "open"
    taken = "; ".join(f"{a['intent']} {a['target'] or '(by hand)'}: {a['status']}" for a in mine)
    return {
        "incident_id": incident["incident_id"],
        "exercise_run_id": incident.get("exercise_run_id") or NO_EXERCISE,
        "target_asset": incident["target_asset"],
        "mitre_technique_id": incident["techniques"][-1],  # how far the attacker got
        "mttd_sec": _seconds(incident.get("attack_start_utc") or incident["detected_utc"], incident["detected_utc"]),
        "mttc_sec": _seconds(received, contained),
        "mttr_sec": _seconds(received, resolved_at or now),
        "containment_action": action,
        "residual_status": status,
        "explanation": f"Stages {' -> '.join(incident['techniques'])}. {' '.join(incident['reasons'][:2])} "
                       f"Actions: {taken or 'none'}.",
        "timestamp_utc": incident["detected_utc"],
    }


def finding_record(result, now=None):
    """The virtual patch result for a Red finding, so GRC can update residual risk."""
    now = now or now_text()
    seen = "detected" if result.get("detected") else "not detected"  # set by the integrated platform (integration/)
    return {
        "incident_id": str(uuid.uuid5(uuid.NAMESPACE_URL, result["finding_id"])),
        "exercise_run_id": result["exercise_run_id"],
        "target_asset": result["target_asset"],
        "mitre_technique_id": result["mitre_technique_id"],
        "mttd_sec": _seconds(result["timestamp_utc"], now),  # Blue learned of it when the finding arrived
        "mttc_sec": 0,
        "mttr_sec": 0,
        "containment_action": "none",
        "residual_status": "mitigated" if result["result"] == "blocked" else "open",
        "explanation": f"Red finding {result['finding_id']} ({result['cwe_id']}), {seen} by Blue sensors. "
                       f"Re-test against virtual patches: {result['result']}; {result['note']}.",
        "timestamp_utc": now,
    }


def send(records, url):
    """POST each record to GRC. Returns (new, duplicates, errors)."""
    new, duplicates, errors = 0, 0, []
    for record in records:
        problems = schema_problems(record, "incident.schema.json")
        if problems:
            errors.append(f"{record.get('incident_id')}: {', '.join(problems)}")
            continue
        request = urllib.request.Request(url.rstrip("/") + "/api/v1/incidents", json.dumps(record).encode(),
                                         {"Content-Type": "application/json"}, method="POST")
        try:
            with _direct.open(request, timeout=5) as response:
                new, duplicates = new + (response.status == 201), duplicates + (response.status == 200)
        except OSError as error:
            errors.append(f"{record['incident_id']}: {error}")
    return new, duplicates, errors
