"""
Build the report-ready metrics from the last run (Step 1.11).

Reads out/run_summary.json (written by run.py) and audit_log.jsonl, then writes
out/metrics.md and out/metrics.csv and prints the table.

    python run.py            # produce out/run_summary.json first
    python make_report.py    # then build the metrics

Options:
    --summary out/run_summary.json   --audit audit_log.jsonl   --out out
"""

import argparse
import json
from pathlib import Path

from agent.metrics import compute_metrics, to_markdown, to_csv


def main() -> None:
    ap = argparse.ArgumentParser(description="Build Red Team run metrics")
    ap.add_argument("--summary", default="out/run_summary.json")
    ap.add_argument("--audit", default="audit_log.jsonl")
    ap.add_argument("--out", default="out")
    args = ap.parse_args()

    summary_path = Path(args.summary)
    if not summary_path.exists():
        raise SystemExit(f"no run summary at {summary_path} -- run `python run.py` first")

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    metrics = compute_metrics(summary, audit_path=args.audit)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    md = to_markdown(metrics)
    (out / "metrics.md").write_text(md, encoding="utf-8")
    (out / "metrics.csv").write_text(to_csv(metrics), encoding="utf-8")

    print(md)
    print(f"Wrote {out/'metrics.md'} and {out/'metrics.csv'}")


if __name__ == "__main__":
    main()
