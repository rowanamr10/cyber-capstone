"""Step 2.4 - label the dataset from ground truth, and split it for ML (SRS M06-02, DEP-02).

An event is malicious (label 1) only if it is inside an attack stage's time window AND matches
that stage's indicators (e.g. attacker source IP). Benign events that happen to fall inside the
window stay label 0 - this keeps the confusion matrix honest.
"""

def _matches(event, match):
    for key, value in match.items():
        if key == "domain_suffix":
            if not (event.get("domain") or "").endswith(value):
                return False
        elif event.get(key) != value:
            return False
    return True


def label_events(events, truth):
    """Return one label row per event. Also copies exercise_run_id onto matched events (scoring only)."""
    rows = []
    for ev in events:
        row = {"event_id": ev["event_id"], "label": 0, "mitre": None, "scenario": None, "exercise_run_id": None}
        for run in truth:
            for st in run["stages"]:
                if st["start"] <= ev["timestamp_utc"] <= st["end"] and _matches(ev, st["match"]):
                    row.update(label=1, mitre=st["mitre"], scenario=run["scenario"],
                               exercise_run_id=run["exercise_run_id"])
                    ev["exercise_run_id"] = run["exercise_run_id"]
        rows.append(row)
    return rows


def strip_for_ml(event):
    """DEP-02: the exercise tag must never reach the ML features (it would leak the answer)."""
    return {k: v for k, v in event.items() if k not in ("exercise_run_id", "event_id", "raw_log")}


def split_by_scenario(events, rows, test_scenario, test_fraction=0.3):
    """Hold out one whole attack scenario (+ the last 30% of benign time) as test data.

    Splitting by scenario, not random rows, means the model is tested on an attack it never saw.
    """
    benign = [(e, r) for e, r in zip(events, rows) if r["label"] == 0]
    cut = int(len(benign) * (1 - test_fraction))
    train = benign[:cut] + [(e, r) for e, r in zip(events, rows) if r["label"] == 1 and r["scenario"] != test_scenario]
    test = benign[cut:] + [(e, r) for e, r in zip(events, rows) if r["scenario"] == test_scenario]
    return train, test
