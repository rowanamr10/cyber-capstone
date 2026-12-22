"""Step 2.9 - virtual patches, and re-testing the Red Team's PoCs against them (SRS M07-04).

A virtual patch is a WAF rule that stops an exploit before the code is fixed. Here the WAF is
simulated: each request of a Red finding (API-03 verified_poc.request) is checked against the rules.
A chain is broken if any one of its steps is blocked.

A signature cannot know who owns an object, so IDOR/BOLA (CWE-639) stays open until the code is fixed.
"""
import json
import re
from pathlib import Path
from urllib.parse import unquote

RULES = json.loads((Path(__file__).resolve().parents[1] / "knowledge" / "virtual_patches.json")
                   .read_text(encoding="utf-8"))
_REQUEST = re.compile(r"^(GET|POST|PUT|PATCH|DELETE) /|^PROMPT ")


def normalise(request):
    """Undo the usual evasion tricks (URL encoding, inline SQL comments) before matching."""
    return re.sub(r"/\*.*?\*/", " ", unquote(unquote(request)))


def check(request):
    """Id of the virtual patch that blocks this request, or None if it gets through."""
    text = normalise(request)
    return next((r["id"] for r in RULES if re.search(r["pattern"], text, re.IGNORECASE)), None)


def retest(findings):
    """Replay every verified Red PoC against the virtual patches."""
    results = []
    for f in findings:
        if f.get("exploit_status") != "verified":
            continue  # API-03 only carries proven exploits
        requests = [line for line in f["verified_poc"]["request"].splitlines() if _REQUEST.match(line)]
        rules = [check(line) for line in requests]
        rule = next((r for r in rules if r), None)
        if not requests:
            status, note = "not_tested", "the finding has no reproducible request"
        elif rule:
            status, note = "blocked", f"{rule} blocks step {rules.index(rule) + 1} of {len(requests)}"
        else:
            status, note = "not_blocked", ("a WAF cannot check who owns an object: fix the check in code"
                                           if f["cwe_id"] == "CWE-639" else "no virtual patch matches")
        results.append({**{k: f[k] for k in ("finding_id", "exercise_run_id", "target_asset", "cwe_id",
                                            "mitre_technique_id", "timestamp_utc")},
                        "result": status, "rule": rule, "note": note})
    return results
