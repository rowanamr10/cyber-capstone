"""Build the trace view for a run folder: python run_trace.py out/2026-...   (default: the newest run)

Writes trace.html in that folder and prints its path. A normal run and the evasion round already write it;
this is for rebuilding it, or building it for an older run.
"""
import sys
import webbrowser
from pathlib import Path

from loop import ROOT
from loop.trace import build

if __name__ == "__main__":
    if len(sys.argv) > 1:
        folder = Path(sys.argv[1])
    else:
        runs = sorted(p for p in (ROOT / "out").glob("*") if (p / "journal.jsonl").exists())
        if not runs:
            raise SystemExit("No run found in out/. Run run_loop.py or run_round.py first.")
        folder = runs[-1]
    page = build(folder)
    print(f"Trace written: {page}")
    try:
        webbrowser.open(page.as_uri())
    except Exception:
        pass
