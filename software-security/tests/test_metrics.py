"""
Tests for agent/metrics.py (Step 1.11).
"""

import json

from agent import metrics

SUMMARY = {
    "exercise_run_id": "run-1",
    "mode": "live",
    "target": "http://127.0.0.1:3000",
    "assets_scanned": 3,
    "findings_exported": 1,
    "by_cwe": {"CWE-89": 1},
    "attempts": {"total": 4, "verified": 1, "failed": 3, "blocked": 0, "error": 0},
    "detection_rate": 0.25,
    "false_positive_rate": 0.0,
    "chain": {"completed": False, "length": 0},
    "duration_seconds": 14.4,
}


def test_core_metrics():
    m = metrics.compute_metrics(SUMMARY)
    assert m["detection_rate"] == 0.25
    assert m["precision"] == 1.0            # no false positives by construction
    assert m["false_positive_rate"] == 0.0
    assert m["mean_seconds_per_attempt"] == 3.6
    assert m["findings_exported"] == 1


def test_precision_is_one_even_for_a_full_run():
    full = dict(SUMMARY)
    full["findings_exported"] = 5
    full["attempts"] = {"total": 6, "verified": 6, "failed": 0, "blocked": 0, "error": 0}
    m = metrics.compute_metrics(full)
    assert m["precision"] == 1.0
    assert m["detection_rate"] == 1.0


def test_audit_counts_sent_and_blocked(tmp_path):
    audit = tmp_path / "audit_log.jsonl"
    audit.write_text(
        '{"url":"http://127.0.0.1:3000/","status":200}\n'
        '{"url":"http://8.8.8.8/","status":"BLOCKED","reason":"out of scope"}\n'
        '{"url":"http://127.0.0.1:3000/x","status":404}\n',
        encoding="utf-8")
    m = metrics.compute_metrics(SUMMARY, audit_path=audit)
    assert m["requests_sent"] == 2
    assert m["requests_blocked_by_allowlist"] == 1


def test_markdown_and_csv_render():
    m = metrics.compute_metrics(SUMMARY)
    md = metrics.to_markdown(m)
    assert "Detection rate" in md and "100.0%" in md and "CWE-89" in md
    csv = metrics.to_csv(m)
    assert "metric,value" in csv
    assert "detection_rate,0.25" in csv
    assert "findings_CWE-89,1" in csv
