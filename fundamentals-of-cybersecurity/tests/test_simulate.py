"""Step 2.3 tests: simulated logs parse cleanly, attacks land inside ground-truth windows."""
import json

from pipeline.normalize import normalize_dir
from pipeline.simulate import simulate


def _run(tmp_path, **kw):
    truth = simulate(tmp_path, seed=7, minutes=120, **kw)
    events, dead = normalize_dir(tmp_path)
    return truth, events, dead


def test_every_generated_line_parses(tmp_path):
    _, events, dead = _run(tmp_path)
    assert dead == [] and len(events) > 500


def test_three_scenarios_with_multiple_stages(tmp_path):
    truth, _, _ = _run(tmp_path)
    assert [r["scenario"] for r in truth] == ["S1_network", "S2_windows_ad", "S3_linux"]
    assert all(len(r["stages"]) >= 2 for r in truth)
    assert json.loads((tmp_path / "ground_truth.json").read_text())[0]["exercise_run_id"] == truth[0]["exercise_run_id"]


def test_attack_signals_appear_inside_their_windows(tmp_path):
    truth, events, _ = _run(tmp_path)
    win = {s["mitre"]: (s["start"], s["end"]) for r in truth for s in r["stages"]}
    rc4 = [e for e in events if e["mitre_hint"] == "T1558.003"]
    arp = [e for e in events if e["event_type"] == "arp_change"]
    assert rc4 and all(win["T1558.003"][0] <= e["timestamp_utc"] <= win["T1558.003"][1] for e in rc4)
    assert len(arp) == 1 and win["T1557.002"][0] <= arp[0]["timestamp_utc"] <= win["T1557.002"][1]
    tunnel = [e for e in events if (e["domain"] or "").endswith("exfil-lab.test")]
    assert len(tunnel) == 60


def test_benign_only_has_noise_but_no_attacks(tmp_path):
    truth, events, _ = _run(tmp_path, attacks=())
    assert truth == []
    assert not any(e["mitre_hint"] in ("T1558.003", "T1557.002") for e in events)
    assert any(e["event_type"] == "logon_failed" for e in events)   # typo noise exists
    assert any(e["event_type"] == "cron_change" for e in events)    # admin cron noise exists


def test_same_seed_same_output(tmp_path):
    simulate(tmp_path / "a", seed=3)
    simulate(tmp_path / "b", seed=3)
    assert (tmp_path / "a" / "windows_security.jsonl").read_text() == (tmp_path / "b" / "windows_security.jsonl").read_text()
