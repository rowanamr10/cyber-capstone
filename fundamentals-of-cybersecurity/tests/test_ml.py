"""Step 2.5 tests: behaviour features (DEP-02, no memorised IPs), both models, explanations."""
import pytest

from ml_detect import make_run
from pipeline.features import FEATURES, build_features, entropy
from pipeline.labels import label_events
from pipeline.ml import Detector, ml_alerts, training_data

ALL = ("network", "windows", "linux")


def _train(folder, attacks=ALL):
    X, y = training_data([make_run(folder / str(s), s, attacks=attacks) for s in (101, 102, 103)])
    return Detector().fit(X, y)


@pytest.fixture(scope="module")
def new_day(tmp_path_factory):
    return make_run(tmp_path_factory.mktemp("new"), 1)


@pytest.fixture(scope="module")
def detector(tmp_path_factory):
    return _train(tmp_path_factory.mktemp("train"))


def _caught(alerts, events, truth):
    """Which attack techniques have at least one of their events inside an alert."""
    labels = {r["event_id"]: r for r in label_events(events, truth)}
    return {labels[i]["mitre"] for a in alerts for i in a["evidence_event_ids"] if labels[i]["label"]}


def test_entropy_random_names_score_higher():
    assert entropy("mail") < entropy("x9q2kf7lmz0p4ra8vbn3")


def test_features_ignore_exercise_tag_and_attacker_address(new_day):
    events, _ = new_day
    changed = [dict(e, exercise_run_id="tag", src_ip="192.0.2.9" if e["src_ip"] == "10.10.0.66" else e["src_ip"])
               for e in events]
    assert build_features(changed) == build_features(events)
    assert len(build_features(events)[0]) == len(FEATURES)


def test_models_find_behaviour_attacks_on_a_new_day(detector, new_day):
    events, truth = new_day
    sure = [a for a in ml_alerts(detector, events) if a["confidence"] == "high"]
    assert {"T1557.002", "T1071.004", "T1110.003", "T1558.003", "T1110.001"} <= _caught(sure, events, truth)


def test_every_alert_is_explained_with_evidence(detector, new_day):
    events, _ = new_day
    alerts = ml_alerts(detector, events)
    assert alerts
    for a in alerts:
        assert a["evidence_event_ids"] and a["top_features"] and "Main reasons" in a["explanation"]
        assert a["confidence"] in ("high", "low")
        if a["rule_id"] == "ML-ANOMALY":
            assert a["confidence"] == "low"  # unknown = a human decides


def test_unseen_dns_tunnel_is_noticed_but_not_trusted(tmp_path, new_day):
    """Train with NO network attack: the tunnel must still be flagged, with low confidence."""
    events, truth = new_day
    blind = _train(tmp_path, attacks=("windows", "linux"))
    labels = {r["event_id"]: r for r in label_events(events, truth)}
    tunnel = [a for a in ml_alerts(blind, events)
              if any(labels[i]["mitre"] == "T1071.004" for i in a["evidence_event_ids"])]
    assert tunnel and all(a["confidence"] == "low" for a in tunnel)
