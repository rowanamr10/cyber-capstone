"""Step 2.7 demo: python triage.py        -> incidents and briefs (no LLM, no network)
                   python triage.py --llm  -> Claude writes the summaries (needs credentials, costs money)
Writes out/incidents.jsonl and out/briefs.md
"""
import argparse
import json
from pathlib import Path

from pipeline.evaluate import make_days, train_detector
from pipeline.grc import ASSETS, correlate, load_assets
from pipeline.ml import ml_alerts
from pipeline.rules import run_rules
from pipeline.triage import brief, group_incidents

HERE = Path(__file__).resolve().parent


def markdown(items):
    parts = ["# Incident briefs"]
    for incident, b in items:
        parts.append(
            f"## [{incident['severity'].upper()}] {b['title']}\n\n{b['summary']}\n\n"
            f"- Techniques: {', '.join(incident['techniques']) or 'none confirmed'}\n"
            f"- Detected by: {', '.join(incident['alert_rule_ids'])}\n"
            f"- Recommended action: {b['recommended_action']}\n"
            f"- Why it was flagged:\n" + "".join(f"  - {r}\n" for r in incident["reasons"]) +
            f"- Steps: {'; '.join(b['recommended_steps'])}\n"
            f"- Summary written by: {b['generated_by']}"
            + (f" (LLM answer not used: {b['llm_rejected']})" if "llm_rejected" in b else ""))
    return "\n\n".join(parts) + "\n"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--assets", default=ASSETS, help="GRC asset profiles: a file or a GRC URL (API-01)")
    p.add_argument("--llm", action="store_true", help="let Claude write summaries of high-confidence incidents")
    a = p.parse_args()
    out = Path(a.out)
    llm = None
    if a.llm:
        from pipeline.llm import claude_summarize as llm

    detector = train_detector(out / "models")
    events, truth = make_days(out / "triage", [a.seed])[0]
    by_id = {e["event_id"]: e for e in events}
    alerts = run_rules(events) + ml_alerts(detector, events)
    tiers = {x["asset_id"]: x["criticality_tier"] for x in load_assets(a.assets)}
    incidents = group_incidents(alerts, tiers)
    correlate(incidents, events, truth)  # which Red exercise run: added after detection, for reporting only
    # The LLM is only asked about confirmed incidents, to keep cost and noise low.
    items = [(i, brief(i, by_id, llm if i["confidence"] == "high" else None)) for i in incidents]

    out.mkdir(exist_ok=True)
    (out / "incidents.jsonl").write_text("".join(json.dumps({**i, "brief": b}) + "\n" for i, b in items),
                                         encoding="utf-8")
    (out / "briefs.md").write_text(markdown(items), encoding="utf-8")

    confirmed = [(i, b) for i, b in items if i["confidence"] == "high"]
    print(f"{len(events)} events -> {len(alerts)} alerts -> {len(incidents)} incidents "
          f"({len(confirmed)} confirmed, {len(incidents) - len(confirmed)} to review)")
    for i, b in confirmed:
        print(f"\n[{i['severity'].upper()}] {b['title']}\n  {b['summary']}\n  action: {b['recommended_action']}"
              f"  (by {b['generated_by']})")
        if "llm_rejected" in b:
            print(f"  LLM answer not used: {b['llm_rejected']}")
    print("\nReview queue (low confidence, no action):")
    for i, b in items:
        if i["confidence"] == "low":
            print(f"  [{i['severity']}] {i['target_asset']} {i['first_seen_utc']} {b['title']}")
    print(f"\nFull briefs: {out / 'briefs.md'}")


if __name__ == "__main__":
    main()
