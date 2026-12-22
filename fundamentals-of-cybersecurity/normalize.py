"""Step 2.2 demo: python normalize.py  ->  out/events.jsonl + out/dead_letter.jsonl"""
import argparse
import json
from pathlib import Path

from pipeline.normalize import normalize_dir

HERE = Path(__file__).resolve().parent


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--raw", default=HERE / "samples" / "raw")
    p.add_argument("--assets", default=HERE.parent / "shared" / "mock" / "assets.json")
    p.add_argument("--out", default=HERE / "out")
    a = p.parse_args()
    events, dead = normalize_dir(a.raw, a.assets)
    out = Path(a.out)
    out.mkdir(exist_ok=True)
    (out / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    (out / "dead_letter.jsonl").write_text("".join(json.dumps(d) + "\n" for d in dead), encoding="utf-8")
    print(f"{len(events)} events normalized, {len(dead)} sent to dead-letter -> {out}")
    for e in events[:15]:
        print(f"  {e['event_id']} {e['timestamp_utc']} {e['source_type']:<9} {e['event_type']:<15} "
              f"host={e['host_id']:<11} src={e['src_ip']} mitre={e['mitre_hint']}")
    if len(events) > 15:
        print(f"  ... {len(events) - 15} more in {out / 'events.jsonl'}")


if __name__ == "__main__":
    main()
