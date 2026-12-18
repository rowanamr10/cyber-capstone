"""
Exporter for the Software Security (CNC 418) agent. SRS M06 (reporting) and the
shared API-03 contract (POST /api/v1/findings).

A verified Finding is turned into:
  1. a JSON object that matches shared/schemas/finding.schema.json exactly, and
  2. a SARIF 2.1.0 run, the industry-standard static-analysis result format, so
     the GRC (CNC 419) and Blue (CNC 411) teams can ingest our results with
     off-the-shelf tooling.

Nothing leaves the agent unless validate_finding() passes. Every finding is
checked against the shared JSON Schema (required fields, string patterns, enums,
and the exploit_status == "verified" gate) before it is written or sent. This is
the last anti-hallucination checkpoint (SRS M04-03): a finding that does not
match the contract is never exported.

Two modes (SRS A-04):
  - standalone : write findings.json + findings.sarif to a folder (no network)
  - integrated : POST each finding to the live API-03 endpoint via ScopedClient
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agent.findings import Finding

# repo root = .../cyber-capstone ; the shared contract lives beside the projects
SCHEMA_PATH = Path(__file__).resolve().parents[2] / "shared" / "schemas" / "finding.schema.json"

_SCHEMA_CACHE: dict | None = None


def load_schema(path: Path | None = None) -> dict:
    """Load the shared finding JSON Schema (cached)."""
    global _SCHEMA_CACHE
    if path is not None:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    if _SCHEMA_CACHE is None:
        _SCHEMA_CACHE = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return _SCHEMA_CACHE


# --- building the shared-contract JSON ---------------------------------------

def finding_to_json(finding: Finding, exercise_run_id: str,
                    finding_id: str | None = None,
                    timestamp_utc: str | None = None) -> dict:
    """
    Turn one verified Finding into the API-03 JSON object. Raises ValueError if
    the finding is not verified (defence in depth: only verified findings exist,
    but the exporter refuses to serialise anything else).
    """
    if not finding.verification.verified:
        raise ValueError(f"refusing to export unverified finding: {finding.title!r}")

    # a single-issue finding has one step; a chain already carries its steps
    steps = finding.chain_steps or [finding.as_step(1)]

    return {
        "finding_id": finding_id or str(uuid.uuid4()),
        "exercise_run_id": exercise_run_id,
        "target_asset": finding.target_asset,
        "cwe_id": finding.cwe_id,
        "stride_category": finding.stride_category,
        "mitre_technique_id": finding.mitre_technique_id,
        "cvss_vector": finding.cvss_vector,
        "exploit_status": "verified",
        "verified_poc": {
            "verification_method": finding.verification.method,
            "request": str(finding.verification.details.get(
                "request", finding.verification.evidence)),
            "evidence": finding.verification.evidence,
        },
        "chain_steps": steps,
        "timestamp_utc": timestamp_utc or _now_utc(),
    }


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- schema validation (the anti-hallucination export gate) ------------------

def validate_finding(obj: dict, schema: dict | None = None) -> list[str]:
    """
    Check obj against the shared schema. Returns a list of human-readable error
    strings; an empty list means the finding matches the contract.
    """
    schema = schema or load_schema()
    errors: list[str] = []
    _check(obj, schema, "finding", errors)
    return errors


def _check(value, schema: dict, path: str, errors: list[str]) -> None:
    """A small validator for the JSON Schema subset the contract uses."""
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum']}")

    t = schema.get("type")
    if t == "object":
        if not isinstance(value, dict):
            errors.append(f"{path}: expected object")
            return
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: missing required field '{req}'")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected field '{key}'")
        for key, sub in props.items():
            if key in value:
                _check(value[key], sub, f"{path}.{key}", errors)
    elif t == "array":
        if not isinstance(value, list):
            errors.append(f"{path}: expected array")
            return
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{path}: needs at least {schema['minItems']} item(s)")
        item_schema = schema.get("items")
        if item_schema:
            for i, item in enumerate(value):
                _check(item, item_schema, f"{path}[{i}]", errors)
    elif t == "string":
        if not isinstance(value, str):
            errors.append(f"{path}: expected string")
            return
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match /{schema['pattern']}/")
    elif t == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append(f"{path}: expected integer")
        elif "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: must be >= {schema['minimum']}")


# --- SARIF 2.1.0 -------------------------------------------------------------

TOOL_NAME = "CNC418-RedAgent"
TOOL_URI = "https://github.com/rowanamr10/cyber-capstone"


def to_sarif(findings_json: list[dict]) -> dict:
    """Turn a list of API-03 JSON findings into one SARIF 2.1.0 run."""
    rules: dict[str, dict] = {}
    results = []
    for f in findings_json:
        cwe = f["cwe_id"]
        if cwe not in rules:
            rules[cwe] = {
                "id": cwe,
                "name": cwe.replace("-", ""),
                "shortDescription": {"text": f"Weakness {cwe}"},
                "properties": {"cwe": cwe},
            }
        results.append({
            "ruleId": cwe,
            "level": "error",  # every finding here is a verified exploit
            "message": {"text": f["verified_poc"]["evidence"]},
            "locations": [{
                "logicalLocations": [{"name": f["target_asset"], "kind": "resource"}],
            }],
            "properties": {
                "finding_id": f["finding_id"],
                "exercise_run_id": f["exercise_run_id"],
                "target_asset": f["target_asset"],
                "stride_category": f["stride_category"],
                "mitre_technique_id": f["mitre_technique_id"],
                "cvss_vector": f["cvss_vector"],
                "verification_method": f["verified_poc"]["verification_method"],
                "chain_steps": f["chain_steps"],
            },
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "informationUri": TOOL_URI,
                "version": "1.0.0",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


# --- export (standalone) and send (integrated) -------------------------------

def export_findings(findings: list[Finding], exercise_run_id: str,
                    schema: dict | None = None,
                    finding_id=None, timestamp_utc=None):
    """
    Validate every finding against the shared schema and return
    (findings_json, sarif). Raises ValueError listing all failures if any
    finding does not match the contract -- nothing is exported partially.
    """
    schema = schema or load_schema()
    findings_json = []
    all_errors = []
    for i, f in enumerate(findings):
        obj = finding_to_json(f, exercise_run_id,
                              finding_id=finding_id, timestamp_utc=timestamp_utc)
        errs = validate_finding(obj, schema)
        if errs:
            all_errors += [f"finding {i} ({f.title!r}): {e}" for e in errs]
        findings_json.append(obj)
    if all_errors:
        raise ValueError("findings do not match the shared contract:\n  "
                         + "\n  ".join(all_errors))
    return findings_json, to_sarif(findings_json)


def write_reports(findings: list[Finding], exercise_run_id: str, out_dir,
                  schema: dict | None = None):
    """Standalone mode (A-04): write findings.json and findings.sarif to disk."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    findings_json, sarif = export_findings(findings, exercise_run_id, schema=schema)
    json_path = out / "findings.json"
    sarif_path = out / "findings.sarif"
    json_path.write_text(json.dumps(findings_json, indent=2), encoding="utf-8")
    sarif_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return json_path, sarif_path


def send_findings(findings: list[Finding], exercise_run_id: str, client,
                  base_url: str, schema: dict | None = None) -> list:
    """
    Integrated mode (A-04): POST each validated finding to API-03
    (POST /api/v1/findings) through the ScopedClient, which keeps us inside the
    hard-coded lab allowlist and adds the X-Exercise-Run-ID header. Returns the
    list of responses.
    """
    findings_json, _ = export_findings(findings, exercise_run_id, schema=schema)
    url = base_url.rstrip("/") + "/api/v1/findings"
    responses = []
    for obj in findings_json:
        responses.append(client.post(url, json=obj))
    return responses
