"""The failure drill: python run_drill.py

Stops GRC, the firewall and the LLM during an exercise, sends wrong, repeated and late messages, and checks what survives.
No key and no internet are needed. The result is in out/drill_.../drill.json
"""
import json
from datetime import datetime, timezone

from loop import ROOT
from loop.drill import Drill

if __name__ == "__main__":
    out = ROOT / "out" / f"drill_{datetime.now(timezone.utc):%Y-%m-%d_%H%M%S}"
    out.mkdir(parents=True)
    print("Starting GRC ...")
    results = Drill(out).run()
    (out / "drill.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    passed = sum(r["passed"] for r in results)
    print(f"\n{passed} of {len(results)} checks passed. Details: {out}")
    raise SystemExit(passed != len(results))
