"""The live Red-evasion vs Blue-adaptation round: python run_round.py

Red is told to get past Blue's virtual patch; Blue detects, explains, learns the new signature and contains, live;
GRC moves the residual risk during the round; and the same attack against a repaired login is refused because it
cannot be verified. No key and no internet are needed. Everything is written to out/round_...
"""
import json
from datetime import datetime, timezone

from loop import ROOT
from loop.round import Round
from loop.scenario import start_grc, stop_grc

if __name__ == "__main__":
    out = ROOT / "out" / f"round_{datetime.now(timezone.utc):%Y-%m-%d_%H%M%S}"
    (out / "grc").mkdir(parents=True)
    print("Starting GRC ...")
    server, url = start_grc(out / "grc")
    try:
        result = Round(out, url).run()
    finally:
        pass
    moments = list(result["risks"])
    print(f"\nResidual risk (0-100){''.join(f'{m:>22}' for m in moments)}")
    for risk_id in result["risks"]["before"]:
        row = [result["risks"][m][risk_id] for m in moments]
        if len(set(row)) > 1:
            print(f"  {risk_id:<19}{''.join(f'{v:>22}' for v in row)}")
    print(f"\nRed got past the patch with: {result['winner']}\nBlue learned: {result['learned']}")
    print(f"Exercise run {result['run_id']}\nTimed log: {out}")
    stop_grc(server)
