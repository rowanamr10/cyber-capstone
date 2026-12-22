"""Step 2.10 tests: real-time detection, the lab's syslog lines, and a safe dashboard."""
import json
from datetime import timezone

from dashboard import build
from pipeline.adapters import default_drivers
from pipeline.evaluate import make_days, train_detector
from pipeline.grc import load_assets
from pipeline.live import LiveResponder, event_time
from pipeline.parsers import parse_linux_auth
from pipeline.rules import run_rules
from pipeline.soar import Soar


def test_each_attack_is_contained_while_it_happens(tmp_path):
    events, truth = make_days(tmp_path / "day", [1])[0]
    tiers = {a["asset_id"]: a["criticality_tier"] for a in load_assets()}
    clock = [None]
    soar = Soar(default_drivers(), now=lambda: clock[0])
    live = LiveResponder(train_detector(tmp_path / "models"), tiers, soar)
    contained_at = {}
    for n in range(1, len(events) + 1):
        if n < len(events) and events[n]["timestamp_utc"] == events[n - 1]["timestamp_utc"]:
            continue  # look once per second of log time, after all its events arrived
        clock[0] = event_time(events[n - 1]).replace(tzinfo=timezone.utc)
        for action in live.step(events[:n])[1]:
            contained_at.setdefault((action["intent"], action["target"]), events[n - 1]["timestamp_utc"])
    windows_attack, linux_attack = truth[1]["stages"], truth[2]["stages"]
    assert contained_at[("block_ip", "10.10.0.66")] < windows_attack[0]["end"]  # before the spray finishes
    assert contained_at[("disable_account", "deploy")] <= linux_attack[2]["start"]  # before persistence
    assert ("isolate_host", "AST-LNX-01") in contained_at
    assert len(soar.actions) == len({(a["intent"], a["target"]) for a in soar.actions})  # nothing repeated


def test_the_live_lab_log_lines_are_understood():
    lines = [f"Dec 22 21:00:{i:02d} app-srv01 sshd[9]: Failed password for deploy from 10.10.0.66 port 4000 ssh2"
             for i in range(12)]
    lines.append("Dec 22 21:00:20 app-srv01 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash -c x")
    lines.append("Dec 22 21:00:30 app-srv01 crontab[77]: (root) REPLACE (root)")
    events = [parse_linux_auth(line) for line in lines]
    for n, event in enumerate(events):
        event["event_id"] = f"evt-{n}"
    assert {a["rule_id"] for a in run_rules(events)} == {"SSH-BRUTE-01", "SUDO-SHELL-01", "CRON-PERSIST-01"}


def test_dashboard_never_turns_log_text_into_html(tmp_path):
    incident = {"severity": "high", "target_asset": "AST-LNX-01", "confidence": "high",
                "brief": {"title": "<script>alert(1)</script>"}, "reasons": ["<img onerror=x>"],
                "evidence_event_ids": ["evt-1"]}
    (tmp_path / "incidents.jsonl").write_text(json.dumps(incident), encoding="utf-8")
    page = build(tmp_path)
    assert "<script>" not in page and "<img" not in page and "&lt;script&gt;" in page
