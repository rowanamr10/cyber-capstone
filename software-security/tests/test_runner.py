"""
End-to-end test for the runner (Step 1.10), offline mode.

It drives the whole pipeline (plan -> attack -> verify -> chain -> export) against
the in-process lab and checks that real, verified findings come out, the artifacts
are written, and the metrics are consistent (0 false positives by construction).
"""

import json
import uuid

from agent.state import StateStore
from agent.llm_client import LLMClient
from agent.orchestrator import load_assets
from agent.offline_lab import (OfflineLab, offline_creds, offline_ask_llm,
                               build_offline_chain)
from agent.runner import execute_run


def run_offline(tmp_path):
    run_id = str(uuid.uuid4())
    state = StateStore(run_id, db_path=str(tmp_path / "state.db"))
    state.save_credential("user_a", "jwt", "a")
    state.save_credential("user_b", "jwt", "b")
    findings, summary = execute_run(
        load_assets(), OfflineLab(), state, exercise_run_id=run_id,
        ask_llm=offline_ask_llm, llm=LLMClient(), creds=offline_creds(),
        out_dir=str(tmp_path / "out"),
        chain=build_offline_chain("http://127.0.0.1:3000"),
        mode="offline", target="http://127.0.0.1:3000", log=lambda *a: None)
    state.close()
    return findings, summary


def test_pipeline_produces_verified_findings(tmp_path):
    findings, summary = run_offline(tmp_path)
    # the four single-issue modules plus the chain finding
    assert len(findings) == 5
    assert all(f.verification.verified for f in findings)
    cwes = sorted(f.cwe_id for f in findings)
    assert "CWE-89" in cwes and "CWE-1427" in cwes and cwes.count("CWE-639") == 3


def test_chain_is_completed(tmp_path):
    _, summary = run_offline(tmp_path)
    assert summary["chain"]["completed"] is True
    assert summary["chain"]["length"] == 2


def test_metrics_are_consistent(tmp_path):
    findings, summary = run_offline(tmp_path)
    assert summary["findings_exported"] == len(findings)
    assert summary["false_positive_rate"] == 0.0
    assert summary["attempts"]["verified"] >= 5
    assert summary["detection_rate"] > 0.0
    assert summary["by_cwe"]["CWE-639"] == 3


def test_artifacts_are_written_and_valid(tmp_path):
    run_offline(tmp_path)
    out = tmp_path / "out"
    data = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    sarif = json.loads((out / "findings.sarif").read_text(encoding="utf-8"))
    summary = json.loads((out / "run_summary.json").read_text(encoding="utf-8"))
    assert len(data) == 5
    assert all(f["exploit_status"] == "verified" for f in data)
    assert sarif["version"] == "2.1.0"
    assert summary["mode"] == "offline"


def test_exported_pocs_carry_the_reproducible_request(tmp_path):
    run_offline(tmp_path)
    data = json.loads((tmp_path / "out" / "findings.json").read_text(encoding="utf-8"))
    requests = [f["verified_poc"]["request"] for f in data]
    assert all(r.startswith(("GET /", "POST /", "PROMPT ")) for r in requests)
    assert any("\nGET /rest/basket/2" in r for r in requests)  # the chain keeps both steps
