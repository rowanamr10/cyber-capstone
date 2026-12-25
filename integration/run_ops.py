"""Run the platform with roles, a tamper-evident log, AI cost and quality gates: python run_ops.py

One sign-in gives each portal a signed token; the guard checks every action and writes it to a hash-chained log;
the AI summaries are metered against a budget; three quality gates decide the release. No key, no internet.
Everything is written to out/ops_.../ (ops.json, audit_chain.jsonl, and the usual run files).
"""
from datetime import datetime, timezone

from loop import ROOT
from loop.ops import Ops
from loop.scenario import start_grc, stop_grc

if __name__ == "__main__":
    out = ROOT / "out" / f"ops_{datetime.now(timezone.utc):%Y-%m-%d_%H%M%S}"
    (out / "grc").mkdir(parents=True)
    print("Starting GRC ...")
    server, url = start_grc(out / "grc")
    try:
        result = Ops(out, url).run()
    finally:
        stop_grc(server)
    print(f"\nExercise run {result['run_id']}")
    print(f"Tamper-evident log intact: {result['ledger_ok']}; a change is caught: {result['tamper_caught']}")
    print(f"AI cost: ${result['total_cost']}  over budget: {result['over_budget'] or 'none'}")
    print(f"Release: {'approved' if result['released'] else 'blocked'}\nAll files: {out}")
    raise SystemExit(0 if (result["ledger_ok"] and result["tamper_caught"] and result["released"]) else 1)
