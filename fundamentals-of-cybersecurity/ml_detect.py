"""Step 2.5 demo: python ml_detect.py  -> train on other simulated days, detect on a new one.
Writes out/ml_alerts.jsonl
"""
import argparse
import json
from pathlib import Path

from pipeline.labels import label_events
from pipeline.ml import Detector, ml_alerts, training_data
from pipeline.normalize import normalize_dir
from pipeline.simulate import simulate

HERE = Path(__file__).resolve().parent
TRAIN_SEEDS = [101, 102, 103, 104, 105]


def make_run(folder, seed, assets=HERE.parent / "shared" / "mock" / "assets.json", **kw):
    truth = simulate(folder, seed=seed, **kw)
    events, _ = normalize_dir(folder, assets)
    return events, truth


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    p.add_argument("--seed", type=int, default=1, help="the unseen day to analyse (not a training seed)")
    p.add_argument("--hide", choices=["network", "windows", "linux"],
                   help="train WITHOUT this attack, to see what happens with an attack never seen before")
    a = p.parse_args()
    out = Path(a.out)
    attacks = [s for s in ("network", "windows", "linux") if s != a.hide]
    X, y = training_data([make_run(out / "train" / str(s), s, attacks=attacks) for s in TRAIN_SEEDS])
    detector = Detector().fit(X, y)
    print(f"Trained on {len(y)} events ({int(y.sum())} malicious) from {len(TRAIN_SEEDS)} simulated days")

    events, truth = make_run(out / "sim", a.seed)
    alerts = ml_alerts(detector, events)
    (out / "ml_alerts.jsonl").write_text("".join(json.dumps(al) + "\n" for al in alerts), encoding="utf-8")
    labels = {r["event_id"]: r for r in label_events(events, truth)}
    print(f"{len(events)} events on the new day, {len(alerts)} ML alerts")
    for al in alerts:
        real = sorted({labels[i]["mitre"] for i in al["evidence_event_ids"] if labels[i]["label"]})
        print(f"\n[{al['rule_id']}] confidence={al['confidence']} {al['mitre_technique_id']} on {al['host_id']} "
              f"at {al['timestamp_utc']}")
        print(f"  why: {al['explanation']}")
        print(f"  ground truth (not seen by the model): {', '.join(real) if real else 'BENIGN -> false alarm'}")


if __name__ == "__main__":
    main()
