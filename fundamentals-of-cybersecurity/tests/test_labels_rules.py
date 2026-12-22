"""Step 2.4 tests: labelling from ground truth, scenario split, DEP-02 strip, and the rules."""
from pipeline.labels import label_events, split_by_scenario, strip_for_ml
from pipeline.normalize import normalize_dir
from pipeline.rules import run_rules
from pipeline.simulate import simulate


def _data(tmp_path, **kw):
    truth = simulate(tmp_path, seed=5, **kw)
    events, _ = normalize_dir(tmp_path)
    return truth, events


def test_labels_only_attack_events(tmp_path):
    truth, events = _data(tmp_path)
    rows = label_events(events, truth)
    bad = {r["mitre"] for r in rows if r["label"]}
    assert bad == {"T1557.002", "T1071.004", "T1110.003", "T1558.003", "T1110.001", "T1548.003", "T1053.003"}
    tunnel = [r for r, e in zip(rows, events) if (e["domain"] or "").endswith("exfil-lab.test")]
    assert len(tunnel) == 60 and all(r["label"] == 1 for r in tunnel)
    admin_sudo = [r for r, e in zip(rows, events) if e["event_type"] == "sudo" and e["user"] == "admin"]
    assert admin_sudo and all(r["label"] == 0 for r in admin_sudo)


def test_strip_for_ml_removes_exercise_tag(tmp_path):
    truth, events = _data(tmp_path)
    label_events(events, truth)
    tagged = next(e for e in events if e["exercise_run_id"])
    assert "exercise_run_id" not in strip_for_ml(tagged)


def test_split_holds_out_whole_scenario(tmp_path):
    truth, events = _data(tmp_path)
    rows = label_events(events, truth)
    train, test = split_by_scenario(events, rows, "S1_network")
    assert not any(r["scenario"] == "S1_network" for _, r in train)
    assert any(r["scenario"] == "S1_network" for _, r in test)


def test_rules_find_every_rule_based_technique_with_evidence(tmp_path):
    _, events = _data(tmp_path)
    alerts = run_rules(events)
    found = {a["mitre_technique_id"] for a in alerts}
    assert found == {"T1110.003", "T1558.003", "T1110.001", "T1557.002", "T1548.003", "T1053.003"}
    assert all(a["evidence_event_ids"] and len(a["explanation"]) > 40 for a in alerts)
    assert len([a for a in alerts if a["rule_id"] == "SPRAY-01"]) == 1  # one attack = one alert


def test_rules_quiet_on_benign_noise(tmp_path):
    _, events = _data(tmp_path, attacks=())
    assert run_rules(events) == []
