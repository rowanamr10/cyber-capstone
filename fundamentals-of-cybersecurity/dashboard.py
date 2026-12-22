"""Step 2.10 - SOC dashboard: one local HTML page from the files in out/.

  python dashboard.py     -> out/dashboard.html (open it in the browser)
Run triage.py, respond.py and export.py first; evaluate.py adds the detection metrics.
"""
import argparse
import json
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
STYLE = """body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1a1a2e}
table{border-collapse:collapse;width:100%;margin-bottom:2rem}td,th{border:1px solid #d0d4dc;padding:.35rem .6rem;text-align:left;vertical-align:top}
th{background:#eef1f6}.critical{background:#ffd9d9}.high{background:#ffe6c7}.medium{background:#fff5c2}.low{background:#eef7ee}"""


def read(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def table(headers, rows, classes=None):
    """Every cell is escaped: log lines are written by the attacker and must never become HTML."""
    if not rows:
        return "<p>Nothing yet.</p>"
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join(
        f'<tr class="{classes[n] if classes else ""}">' + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>"
        for n, row in enumerate(rows))
    return f"<table><tr>{head}</tr>{body}</table>"


def build(out):
    lines = (out / "incidents.jsonl").read_text(encoding="utf-8").splitlines()
    incidents = [json.loads(line) for line in lines]
    actions, sent = read(out / "soar_actions.json"), read(out / "incidents_api04.json")
    patches, evaluation = read(out / "virtual_patches.json"), read(out / "evaluation.json")
    confirmed = [i for i in incidents if i["confidence"] == "high"]
    parts = [f"<h1>Blue Team dashboard</h1><p>{len(confirmed)} confirmed incidents, "
             f"{len(incidents) - len(confirmed)} to review, "
             f"{sum(a['status'] == 'pending_approval' for a in actions)} actions waiting for approval.</p>"]
    parts += ["<h2>Incidents and why they were flagged</h2>", table(
        ["Severity", "Asset", "Incident", "Confidence", "Why", "Evidence"],
        [[i["severity"], i["target_asset"], i["brief"]["title"], i["confidence"], " ".join(i["reasons"][:2]),
          ", ".join(i["evidence_event_ids"][:5])] for i in incidents],
        [i["severity"] for i in incidents])]
    parts += ["<h2>SOAR actions</h2>", table(
        ["Id", "Action", "Target", "Status", "Reason / approver"],
        [[a["id"], a["intent"], a["target"] or "-", a["status"], a["reason"] or a.get("approved_by", "")]
         for a in actions])]
    parts += ["<h2>Incidents sent to GRC (API-04)</h2>", table(
        ["Asset", "Technique", "MTTD s", "MTTC s", "MTTR s", "Containment", "Residual status"],
        [[r[k] for k in ("target_asset", "mitre_technique_id", "mttd_sec", "mttc_sec", "mttr_sec",
                         "containment_action", "residual_status")] for r in sent])]
    parts += ["<h2>Red Team PoCs against virtual patches</h2>", table(
        ["Asset", "Weakness", "Result", "Note"],
        [[p["target_asset"], p["cwe_id"], p["result"], p["note"]] for p in patches])]
    if evaluation:
        parts += ["<h2>Detection performance (test days)</h2>", table(
            ["Method", "TP", "TN", "FP", "FN", "Precision", "Recall", "F1", "Accuracy"],
            [[name] + [r[k] for k in ("tp", "tn", "fp", "fn", "precision", "recall", "f1", "accuracy")]
             for name, r in evaluation["test"].items()])]
    return (f"<!doctype html><meta charset='utf-8'><title>Blue Team dashboard</title><style>{STYLE}</style>"
            + "".join(parts))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    out = Path(p.parse_args().out)
    if not (out / "incidents.jsonl").exists():
        raise SystemExit("Run `python triage.py` first.")
    (out / "dashboard.html").write_text(build(out), encoding="utf-8")
    print(f"Open {out / 'dashboard.html'} in the browser.")


if __name__ == "__main__":
    main()
