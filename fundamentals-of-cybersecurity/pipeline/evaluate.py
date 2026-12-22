"""Step 2.6 - detection performance on labelled test days (SRS M06-05, handout Section 3).

Unit of the confusion matrix = one event: was it malicious (ground truth), and did we flag it?
Three separate sets of simulated days, never mixed:
  train      -> the models learn from these
  validation -> thresholds are chosen on these
  test       -> the reported numbers come from these only
"""
from pathlib import Path

import numpy as np

from pipeline.features import build_features
from pipeline.labels import label_events
from pipeline.ml import Detector, training_data
from pipeline.normalize import normalize_dir
from pipeline.rules import run_rules
from pipeline.simulate import DRIFT, NORMAL, simulate

TRAIN_SEEDS = [101, 102, 103, 104, 105]
VALIDATION_SEEDS = [151, 152, 153]
TEST_SEEDS = [201, 202, 203, 204, 205]
ASSETS = Path(__file__).resolve().parents[2] / "shared" / "mock" / "assets.json"

RF_SWEEP = [0.1, 0.3, 0.5, 0.7, 0.8, 0.9]
IF_SWEEP = [0.0, 0.5, 1.0, 2.0, 5.0]
METHODS = ("rules", "ml", "hybrid", "confident")


def make_days(folder, seeds, **kw):
    """Simulate one day per seed. Returns a list of (events, truth)."""
    days = []
    for seed in seeds:
        raw = Path(folder) / str(seed)
        truth = simulate(raw, seed=seed, **kw)
        events, _ = normalize_dir(raw, ASSETS)
        days.append((events, truth))
    return days


def confusion(actual, predicted):
    """TP/TN/FP/FN and the four scores for two equal-length lists of 0/1."""
    tp = sum(1 for a, p in zip(actual, predicted) if a and p)
    tn = sum(1 for a, p in zip(actual, predicted) if not a and not p)
    fp = sum(1 for a, p in zip(actual, predicted) if not a and p)
    fn = sum(1 for a, p in zip(actual, predicted) if a and not p)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / len(actual) if actual else 0.0
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "precision": round(precision, 3), "recall": round(recall, 3),
            "f1": round(f1, 3), "accuracy": round(accuracy, 3),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def predictions(detector, events):
    """One 0/1 list per method.

    rules      = event is evidence of a rule alert
    ml         = Random Forest or Isolation Forest flags it
    hybrid     = rules or ml (what an analyst sees)
    confident  = rules or a high-probability Random Forest (what may be acted on automatically)
    """
    in_rules = {i for a in run_rules(events) for i in a["evidence_event_ids"]}
    rules = [int(e["event_id"] in in_rules) for e in events]
    proba, rf_flag, anomaly = detector.predict(np.array(build_features(events), dtype=float))
    ml = [int(a or b) for a, b in zip(rf_flag, anomaly)]
    return {"rules": rules, "ml": ml, "hybrid": [int(a or b) for a, b in zip(rules, ml)],
            "confident": [int(a or p >= detector.high_confidence) for a, p in zip(rules, proba)]}


def evaluate(detector, days):
    """Confusion matrix per method over all days, plus how many attack stages were noticed."""
    actual, flagged = [], {m: [] for m in METHODS}
    stages = {m: [0, 0] for m in METHODS}  # [noticed, total]
    missed = {m: set() for m in METHODS}
    for events, truth in days:
        rows = label_events(events, truth)
        preds = predictions(detector, events)
        actual += [r["label"] for r in rows]
        present = {(r["scenario"], r["mitre"]) for r in rows if r["label"]}
        for m in METHODS:
            flagged[m] += preds[m]
            hit = {(r["scenario"], r["mitre"]) for r, p in zip(rows, preds[m]) if r["label"] and p}
            stages[m][0] += len(hit)
            stages[m][1] += len(present)
            missed[m] |= {mitre for _, mitre in present - hit}
    return {m: {**confusion(actual, flagged[m]), "stages_noticed": stages[m][0], "stages_total": stages[m][1],
                "missed_at_least_once": sorted(missed[m])} for m in METHODS}


def train_detector(folder, **kw):
    X, y = training_data(make_days(Path(folder) / "train", TRAIN_SEEDS))
    return Detector(**kw).fit(X, y)


def sweep(detector, days):
    """Sensitivity vs false alarms: ML alone at different thresholds (validation days)."""
    actual, proba, scores = [], [], []
    for events, truth in days:
        X = np.array(build_features(events), dtype=float)
        actual += [r["label"] for r in label_events(events, truth)]
        proba += list(detector.rf.predict_proba(X)[:, 1])
        scores += list(detector.iso.score_samples(X))
    rf = [{"rf_threshold": t, **confusion(actual, [int(p >= t) for p in proba])} for t in RF_SWEEP]
    iso = []
    for pct in IF_SWEEP:  # 0.0 = only stranger than anything seen in training
        cut = np.percentile(detector.iso_train_scores, pct)
        iso.append({"if_percentile": pct,
                    **confusion(actual, [int(p >= detector.rf_threshold or s < cut) for p, s in zip(proba, scores)])})
    return {"random_forest": rf, "isolation_forest": iso}


def run_all(folder):
    """Everything the report needs, as one dict."""
    folder = Path(folder)
    detector = train_detector(folder)
    return {
        "test": evaluate(detector, make_days(folder / "test", TEST_SEEDS, variant=NORMAL)),
        "noisy_normal": evaluate(detector, make_days(folder / "quiet", TEST_SEEDS, attacks=())),
        "drift": evaluate(detector, make_days(folder / "drift", TEST_SEEDS, variant=DRIFT)),
        "sweep": sweep(detector, make_days(folder / "validation", VALIDATION_SEEDS)),
    }
