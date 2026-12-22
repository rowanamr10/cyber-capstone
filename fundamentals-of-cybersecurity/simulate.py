"""Step 2.3 demo: python simulate.py  ->  out/sim/ (raw logs + ground_truth.json)
Then: python normalize.py --raw out/sim
"""
import argparse
from pathlib import Path

from pipeline.simulate import simulate

HERE = Path(__file__).resolve().parent


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out" / "sim")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--minutes", type=int, default=120)
    p.add_argument("--attacks", default="network,windows,linux", help="comma list, or 'none' for benign only")
    a = p.parse_args()
    attacks = [] if a.attacks == "none" else a.attacks.split(",")
    truth = simulate(a.out, a.seed, a.minutes, attacks)
    print(f"Raw logs written to {a.out}")
    for run in truth:
        stages = " -> ".join(s["mitre"] for s in run["stages"])
        print(f"  {run['scenario']:<14} run={run['exercise_run_id'][:8]} target={run['target_asset']:<10} {stages}")


if __name__ == "__main__":
    main()
