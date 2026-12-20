"""
Metrics for the Software Security (CNC 418) agent (Step 1.11, SRS M06 / OQ).

Turns a run_summary.json (from the runner) plus the audit log into the numbers
the report and the oral need, and renders them as a Markdown table and a CSV you
can paste into the report.

Metrics reported:
  - detection rate     : verified attempts / all attempts
  - precision          : verified findings / (verified findings + false positives)
                         -> 1.0 by construction, because only deterministically
                         verified findings are ever exported (M04-03)
  - false-positive rate: 0.0 for the same reason
  - chain success      : whether the 2+-step attack chain completed
  - timing             : total duration and mean seconds per attempt
  - safety             : requests sent vs requests blocked by the allowlist (M04-01)

Recall is intentionally NOT claimed: it needs a fully labelled benchmark of every
vulnerability in the target, which we do not have. That is noted as future work.
"""

from __future__ import annotations

import json
from pathlib import Path


def compute_metrics(summary: dict, audit_path: str | Path | None = None) -> dict:
    a = summary.get("attempts", {})
    total = a.get("total", 0)
    verified = a.get("verified", 0)
    findings = summary.get("findings_exported", 0)
    false_positives = 0                       # the export gate guarantees this

    metrics = {
        "mode": summary.get("mode", ""),
        "target": summary.get("target", ""),
        "exercise_run_id": summary.get("exercise_run_id", ""),
        "assets_scanned": summary.get("assets_scanned", 0),
        "attempts_total": total,
        "attempts_verified": verified,
        "attempts_failed": a.get("failed", 0),
        "attempts_blocked": a.get("blocked", 0),
        "attempts_error": a.get("error", 0),
        "findings_exported": findings,
        "detection_rate": round(verified / total, 3) if total else 0.0,
        "precision": round(findings / (findings + false_positives), 3)
                     if (findings + false_positives) else 0.0,
        "false_positive_rate": 0.0,
        "chain_completed": summary.get("chain", {}).get("completed", False),
        "chain_length": summary.get("chain", {}).get("length", 0),
        "duration_seconds": summary.get("duration_seconds", 0.0),
        "mean_seconds_per_attempt": round(summary.get("duration_seconds", 0.0) / total, 2)
                                    if total else 0.0,
        "by_cwe": dict(summary.get("by_cwe", {})),
    }

    if audit_path is not None and Path(audit_path).exists():
        sent, blocked = 0, 0
        for line in Path(audit_path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("status") == "BLOCKED":
                blocked += 1
            else:
                sent += 1
        metrics["requests_sent"] = sent
        metrics["requests_blocked_by_allowlist"] = blocked

    return metrics


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def to_markdown(metrics: dict) -> str:
    rows = [
        ("Mode", metrics["mode"]),
        ("Target", metrics["target"]),
        ("Assets scanned", metrics["assets_scanned"]),
        ("Attempts (total)", metrics["attempts_total"]),
        ("Verified", metrics["attempts_verified"]),
        ("Failed", metrics["attempts_failed"]),
        ("Blocked (WAF/rate-limit)", metrics["attempts_blocked"]),
        ("Errored", metrics["attempts_error"]),
        ("Findings exported", metrics["findings_exported"]),
        ("Detection rate", _pct(metrics["detection_rate"])),
        ("Precision", _pct(metrics["precision"])),
        ("False-positive rate", _pct(metrics["false_positive_rate"])),
        ("Attack chain", "completed" if metrics["chain_completed"]
         else "not completed"),
        ("Chain length", metrics["chain_length"]),
        ("Duration (s)", metrics["duration_seconds"]),
        ("Mean time / attempt (s)", metrics["mean_seconds_per_attempt"]),
    ]
    if "requests_sent" in metrics:
        rows.append(("Requests sent", metrics["requests_sent"]))
        rows.append(("Requests blocked by allowlist", metrics["requests_blocked_by_allowlist"]))

    lines = ["# Red Team run metrics", "", "| Metric | Value |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in rows]

    lines += ["", "## Findings by CWE", "", "| CWE | Count |", "|---|---|"]
    by_cwe = metrics["by_cwe"] or {"(none)": 0}
    lines += [f"| {cwe} | {n} |" for cwe, n in sorted(by_cwe.items())]

    lines += ["", "_Precision is 100% and the false-positive rate 0% by design: a "
              "finding is exported only after a deterministic verifier proves it "
              "(SRS M04-03). Recall is not claimed; it needs a fully labelled "
              "benchmark of the target (future work)._"]
    return "\n".join(lines) + "\n"


def to_csv(metrics: dict) -> str:
    """A simple metric,value CSV (skips the nested by_cwe)."""
    lines = ["metric,value"]
    for k, v in metrics.items():
        if k == "by_cwe":
            continue
        lines.append(f"{k},{v}")
    for cwe, n in sorted((metrics.get("by_cwe") or {}).items()):
        lines.append(f"findings_{cwe},{n}")
    return "\n".join(lines) + "\n"
