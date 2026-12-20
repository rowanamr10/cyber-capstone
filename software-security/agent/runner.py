"""
End-to-end runner for the Software Security (CNC 418) agent (Step 1.10).

One pipeline that produces the demo artifacts:

    plan  ->  attack + verify  ->  attack chain  ->  export (JSON + SARIF)  ->  metrics

It is deliberately resilient: a module that errors (e.g. the live target is down)
is recorded and skipped, so one failure never kills the whole run. Only verified
findings reach the export, so the false-positive rate is 0 by construction
(SRS M04-03).

Outputs written to out/:
    findings.json     -- the shared API-03 contract (Red -> GRC, Blue)
    findings.sarif    -- SARIF 2.1.0
    run_summary.json  -- the metrics (feeds Step 1.11)
Plus audit_log.jsonl and agent_state.db from the execution/state layers.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from agent.planner import plan
from agent.orchestrator import MODULES, Orchestrator
from agent.modules.base import Context
from agent.chain import chain_to_finding
from agent.exporter import write_reports


def execute_run(assets, client, state, *, exercise_run_id, listener=None, ask_llm=None,
                llm=None, creds=None, out_dir="out", chain=None, mode="offline",
                target="", log=print):
    """Run the whole pipeline. Returns (findings, summary_dict)."""
    t0 = time.time()
    creds = creds or {}

    log("[1/4] Planning target order (GRC criticality; LLM may reorder) ...")
    tasks = plan(assets, state.summary_for_llm(), llm)
    for t in tasks:
        log(f"       - {t['asset_id']} -> {t['module']}")

    log("[2/4] Attacking and verifying (only proven bugs are kept) ...")
    findings = []
    assets_touched = set()
    for task in tasks:
        module = MODULES.get(task["module"])
        if module is None:
            continue
        ctx = Context(
            client=client, state=state,
            base_url=Orchestrator._base_url(assets, task["asset_id"]),
            target_asset=task["asset_id"], listener=listener,
            creds=creds, ask_llm=ask_llm,
        )
        try:
            got = module.run(ctx)
        except Exception as exc:                       # live target down, etc.
            log(f"       ! {task['module']} on {task['asset_id']} errored: {exc}")
            state.record_attempt(task["module"], task["asset_id"], None,
                                 task["module"], "error", note=str(exc)[:120])
            continue
        for f in got:
            log(f"       + VERIFIED {f.cwe_id} on {f.target_asset}: {f.title}")
        findings += got
        assets_touched.add(task["asset_id"])

    log("[3/4] Building the attack chain (2+ verified steps to count) ...")
    chain_completed, chain_len = False, 0
    if chain is not None:
        try:
            result = chain.run(None, state)
            chain_completed, chain_len = result.completed, result.length
            cf = chain_to_finding(
                result, target_asset=(tasks[0]["asset_id"] if tasks else "AST-WEB-01"),
                title="SQLi -> IDOR account takeover")
            if cf is not None:
                findings.append(cf)
                log(f"       + chain verified end to end ({chain_len} steps)")
            else:
                log(f"       - chain too short to count ({chain_len} step)")
        except Exception as exc:
            log(f"       ! chain errored: {exc}")

    log("[4/4] Exporting (validate against the shared contract -> JSON + SARIF) ...")
    json_path, sarif_path = write_reports(findings, exercise_run_id, out_dir)
    summary = build_summary(
        findings, state, mode=mode, target=target, assets_touched=assets_touched,
        chain_completed=chain_completed, chain_len=chain_len,
        duration=time.time() - t0, exercise_run_id=exercise_run_id,
        artifacts={"findings_json": str(json_path), "sarif": str(sarif_path)})
    summary_path = Path(out_dir) / "run_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["artifacts"]["run_summary"] = str(summary_path)
    log(f"       wrote findings.json, findings.sarif, run_summary.json to {out_dir}/")
    return findings, summary


def build_summary(findings, state, *, mode, target, assets_touched, chain_completed,
                  chain_len, duration, exercise_run_id, artifacts) -> dict:
    counts = state.summary_for_llm()["attempt_counts"]      # {outcome: n}
    verified = counts.get("verified", 0)
    failed = counts.get("failed", 0)
    blocked = counts.get("blocked", 0)
    errored = counts.get("error", 0)
    total = verified + failed + blocked + errored
    by_cwe: dict[str, int] = {}
    for f in findings:
        by_cwe[f.cwe_id] = by_cwe.get(f.cwe_id, 0) + 1
    return {
        "exercise_run_id": exercise_run_id,
        "mode": mode,
        "target": target,
        "assets_scanned": len(assets_touched),
        "findings_exported": len(findings),
        "by_cwe": by_cwe,
        "attempts": {"total": total, "verified": verified, "failed": failed,
                     "blocked": blocked, "error": errored},
        # proportion of attempts that were deterministically proven
        "detection_rate": round(verified / total, 3) if total else 0.0,
        # only verified findings are ever exported (M04-03), so this is 0 by design
        "false_positive_rate": 0.0,
        "chain": {"completed": chain_completed, "length": chain_len},
        "duration_seconds": round(duration, 2),
        "artifacts": artifacts,
    }
