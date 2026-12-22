"""Step 2.4 demo: python detect.py  -> simulate, normalize, label, run rules
Writes out/events.jsonl, out/labels.jsonl, out/alerts.jsonl
"""
import argparse
import json
from pathlib import Path

from pipeline.labels import label_events
from pipeline.normalize import normalize_dir
from pipeline.rules import run_rules
from pipeline.simulate import simulate

HERE = Path(__file__).resolve().parent


def _dump(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    out = Path(a.out)
    truth = simulate(out / "sim", seed=a.seed)
    events, dead = normalize_dir(out / "sim", HERE.parent / "shared" / "mock" / "assets.json")
    rows = label_events(events, truth)
    alerts = run_rules(events)
    _dump(out / "events.jsonl", events)
    _dump(out / "labels.jsonl", rows)
    _dump(out / "alerts.jsonl", alerts)
    print(f"{len(events)} events ({sum(r['label'] for r in rows)} malicious), {len(dead)} dead-letter, "
          f"{len(alerts)} rule alerts")
    for al in alerts:
        print(f"\n[{al['rule_id']}] {al['mitre_technique_id']} on {al['host_id']} at {al['timestamp_utc']}")
        print(f"  why: {al['explanation']}")
        print(f"  evidence: {len(al['evidence_event_ids'])} events, e.g. {al['evidence_event_ids'][:3]}")


if __name__ == "__main__":
    main()
