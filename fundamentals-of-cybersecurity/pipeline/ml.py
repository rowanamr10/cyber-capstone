"""Step 2.5 - two ML models and SHAP explanations (SRS M06-02, M06-03).

Random Forest    : supervised, learns from labelled attacks. Good on attacks similar to training.
Isolation Forest : learns only what NORMAL looks like, so it can notice attacks nobody labelled.

An alert never carries only a score: it lists the evidence event ids and the features that pushed
the decision (SHAP values), in plain words.
"""
from datetime import datetime, timedelta

import numpy as np
import shap
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from pipeline.features import DESCRIPTIONS, FEATURES, build_features
from pipeline.labels import label_events

RF_THRESHOLD = 0.5     # probability above this = attack. Lower = more sensitive, more false alarms.
HIGH_CONFIDENCE = 0.8  # only above this may later steps act without a human
IF_PERCENTILE = 0.5    # % of normal training events the Isolation Forest may call strange
GROUP_GAP_S = 120      # events of one source closer than this belong to one alert
TOP_FEATURES = 3

# Suggested MITRE technique from the kind of event that was flagged (analyst/LLM confirms it).
TECHNIQUE_BY_EVENT = {
    "dns_query": "T1071.004", "logon_failed": "T1110.003", "ssh_failed": "T1110.001",
    "kerberos_tgs": "T1558.003", "sudo": "T1548.003", "cron_change": "T1053.003", "arp_change": "T1557.002",
}


def training_data(runs):
    """runs = list of (events, truth). Returns feature matrix X and labels y."""
    X, y = [], []
    for events, truth in runs:
        X += build_features(events)
        y += [row["label"] for row in label_events(events, truth)]
    return np.array(X, dtype=float), np.array(y)


class Detector:
    def __init__(self, rf_threshold=RF_THRESHOLD, if_percentile=IF_PERCENTILE, seed=42,
                 high_confidence=HIGH_CONFIDENCE):
        self.high_confidence = high_confidence
        self.rf_threshold = rf_threshold
        self.if_percentile = if_percentile
        self.rf = RandomForestClassifier(n_estimators=100, max_depth=8, class_weight="balanced",
                                         random_state=seed)
        self.iso = IsolationForest(n_estimators=100, random_state=seed)

    def fit(self, X, y):
        self.rf.fit(X, y)
        normal = X[y == 0]
        self.iso.fit(normal)  # never sees an attack
        self.iso_train_scores = self.iso.score_samples(normal)
        self.iso_cut = np.percentile(self.iso_train_scores, self.if_percentile)
        self.rf_explainer = shap.TreeExplainer(self.rf)
        self.iso_explainer = shap.TreeExplainer(self.iso)
        return self

    def predict(self, X):
        """Returns (rf_probability, rf_flag, anomaly_flag) arrays."""
        proba = self.rf.predict_proba(X)[:, 1]
        return proba, proba >= self.rf_threshold, self.iso.score_samples(X) < self.iso_cut

    def explain(self, x, model):
        """Top features pushing ONE event towards 'attack', as dicts (name, value, shap)."""
        row = np.array([x], dtype=float)
        if model == "rf":
            values = np.asarray(self.rf_explainer.shap_values(row))
            contrib = values[0, :, 1]  # (1 row, features, [normal, attack])
        else:  # Isolation Forest: negative SHAP = shorter isolation path = more unusual
            contrib = -np.asarray(self.iso_explainer.shap_values(row))[0]
        order = np.argsort(contrib)[::-1][:TOP_FEATURES]
        return [{"feature": FEATURES[i], "value": float(x[i]), "shap": round(float(contrib[i]), 3)}
                for i in order if contrib[i] > 0 and contrib[i] >= 0.1 * contrib[order[0]]]


def _time(ev):
    return datetime.strptime(ev["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ")


def _groups(events, indexes):
    """Join flagged events of one source + technique that are close in time (one attack = one alert).

    Events without a technique of their own (e.g. a firewall connection) join that source's
    current alert, so they add evidence instead of creating a second alert.
    """
    latest, groups = {}, []  # source -> the group it last added to
    open_groups = {}         # (source, technique) -> group
    gap = timedelta(seconds=GROUP_GAP_S)
    for i in indexes:
        source = events[i].get("src_ip") or events[i]["host_id"]
        technique = TECHNIQUE_BY_EVENT.get(events[i]["event_type"])
        group = open_groups.get((source, technique)) if technique else latest.get(source)
        if group is None and technique:
            unnamed = open_groups.pop((source, None), None)  # take over earlier unnamed events
            if unnamed:
                group = open_groups[(source, technique)] = unnamed
        if group is None or _time(events[i]) - _time(events[group[-1]]) > gap:
            group = []
            groups.append(group)
            open_groups[(source, technique)] = group
        group.append(i)
        latest[source] = group
    return groups


def ml_alerts(detector, events):
    """Alerts in the same shape as the rule alerts, plus confidence and top_features.

    confidence "high" = the supervised model is sure (probability >= HIGH_CONFIDENCE).
    confidence "low"  = model is unsure, or the event is only unusual compared to normal
                        -> a human reviews it, never auto-contain.
    """
    X = np.array(build_features(events), dtype=float)
    proba, rf_flag, anomaly = detector.predict(X)
    alerts = []
    for group in _groups(events, [i for i in range(len(events)) if rf_flag[i] or anomaly[i]]):
        known = [i for i in group if rf_flag[i]]
        model = "rf" if known else "iso"
        named = [i for i in (known or group) if events[i]["event_type"] in TECHNIQUE_BY_EVENT]
        best = max(named or known or group, key=lambda i: (proba[i], X[i].sum()))
        confident = bool(known) and proba[best] >= detector.high_confidence
        features = detector.explain(X[best], model)
        because = "; ".join(f"{DESCRIPTIONS[f['feature']]} = {f['value']:g} (SHAP +{f['shap']})" for f in features)
        first, last = events[group[0]], events[group[-1]]
        verdict = (f"Random Forest: looks like a known attack (probability {proba[best]:.2f})" if known else
                   "Isolation Forest: unusual compared to normal traffic, not a known attack (needs a human)")
        alerts.append({
            "rule_id": "ML-RF" if known else "ML-ANOMALY",
            "mitre_technique_id": TECHNIQUE_BY_EVENT.get(events[best]["event_type"]),
            "timestamp_utc": last["timestamp_utc"], "first_seen_utc": first["timestamp_utc"],
            "host_id": events[best]["host_id"], "src_ip": events[best].get("src_ip"),
            "user": events[best].get("user"),
            "evidence_event_ids": [events[i]["event_id"] for i in group],
            "explanation": f"{verdict}. {len(group)} event(s) flagged. Main reasons for "
                           f"{events[best]['event_id']}: {because or 'no single feature stands out'}.",
            "source": "ml", "confidence": "high" if confident else "low",
            "probability": round(float(proba[best]), 3), "top_features": features,
        })
    return sorted(alerts, key=lambda a: a["timestamp_utc"])
