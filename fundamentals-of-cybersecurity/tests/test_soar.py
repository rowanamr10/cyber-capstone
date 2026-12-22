"""Step 2.8 tests: vendor drivers, approval gate, guardrails, rate cap, expiry and rollback."""
from datetime import datetime, timedelta, timezone

import pytest

from pipeline import mock_fortigate
from pipeline.adapters import default_drivers
from pipeline.evaluate import make_days, train_detector
from pipeline.ml import ml_alerts
from pipeline.rules import run_rules
from pipeline.soar import Soar
from pipeline.triage import group_incidents, load_tiers


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t


def soar(**kw):
    return Soar(default_drivers(), now=Clock(), **kw)


def block(engine, ip="10.10.0.66"):
    return engine.request("block_ip", ip, "ip")


@pytest.fixture(scope="module")
def incidents(tmp_path_factory):
    folder = tmp_path_factory.mktemp("soar")
    events, _ = make_days(folder / "day", [1])[0]
    alerts = run_rules(events) + ml_alerts(train_detector(folder / "models"), events)
    return group_incidents(alerts, load_tiers())


def test_the_three_attacks_get_the_expected_actions(incidents):
    plan = {(a["intent"], a["target"]): a["status"] for a in soar().respond(incidents)}
    assert plan == {
        ("block_ip", None): "manual",                        # ARP spoofing has no source address
        ("isolate_host", "10.10.0.31"): "pending_approval",  # unknown host
        ("block_ip", "10.10.0.66"): "active",                # temporary block is automatic
        ("disable_account", "judy"): "pending_approval",     # account on the tier 1 domain controller
        ("disable_account", "deploy"): "active",             # tier 3 Linux server
        ("isolate_host", "AST-LNX-01"): "active",
    }


def test_low_confidence_incidents_do_nothing(incidents):
    unsure = [i for i in incidents if i["confidence"] == "low"]
    assert unsure and soar().respond(unsure) == []


def test_one_intent_runs_on_every_firewall_vendor():
    commands = {op["driver"]: op["command"] for op in block(soar())["operations"]}
    assert "add_users" in commands["fortigate"] and commands["cisco_asa"] == "shun 10.10.0.66"


@pytest.mark.parametrize("intent,target,kind", [
    ("block_ip", "10.10.0.1", "ip"),            # gateway
    ("block_ip", "10.10.0.5", "ip"),            # domain controller
    ("block_ip", "8.8.8.8", "ip"),              # outside the lab
    ("block_ip", "10.10.0.66; reboot", "ip"),
    ("isolate_host", "AST-DC-01", "asset"),
    ("disable_account", "root", "account"),
    ("disable_account", "x'; rm -rf /", "account"),  # names come from logs an attacker can write to
])
def test_guardrails_refuse_and_send_nothing(intent, target, kind):
    action = soar().request(intent, target, kind, {"asset": "AST-LNX-01"})
    assert action["status"] == "refused" and action["operations"] == [] and action["reason"]


def test_approve_and_reject():
    engine = soar()
    first = engine.request("disable_account", "judy", "account", {"asset": "AST-DC-01"})
    second = engine.request("disable_account", "admin_ali", "account", {"asset": "AST-LNX-01"})
    assert first["operations"] == [] and second["reason"] == "privileged account"
    assert engine.approve(first["id"], "rowan")["status"] == "active"
    assert engine.reject(second["id"], "rowan")["status"] == "rejected"
    with pytest.raises(ValueError):
        engine.approve(first["id"], "rowan")
    assert [h["by"] for h in first["history"]] == ["soar", "rowan"]  # who did what is recorded


def test_rate_cap_hands_over_to_a_human():
    engine = soar()
    statuses = [block(engine, f"10.10.0.{i}")["status"] for i in range(100, 107)]
    assert statuses == ["active"] * 5 + ["pending_approval"] * 2
    engine.now.t += timedelta(minutes=11)
    assert block(engine, "10.10.0.120")["status"] == "active"


def test_blocks_expire_and_rollback_undoes_them_on_the_firewall():
    server, url, banned = mock_fortigate.start()
    try:
        engine = Soar(default_drivers(url), now=Clock())
        temporary = block(engine)
        account = engine.request("disable_account", "deploy", "account", {"asset": "AST-LNX-01"})
        manual = block(engine, "10.10.0.77")
        assert banned == {"10.10.0.66", "10.10.0.77"} and temporary["operations"][0]["sent"]
        engine.rollback(manual["id"], "rowan")
        assert banned == {"10.10.0.66"} and manual["status"] == "rolled_back"
        assert engine.expire() == []
        engine.now.t += timedelta(minutes=61)
        engine.expire()
        assert banned == set() and temporary["status"] == "expired" and account["status"] == "active"
    finally:
        server.shutdown()


def test_a_firewall_failure_is_not_reported_as_contained():
    action = block(Soar(default_drivers("http://127.0.0.1:1"), now=Clock()))
    assert action["status"] == "failed" and "fortigate" in action["reason"]


def test_dry_run_sends_nothing():
    action = block(Soar(default_drivers("http://127.0.0.1:1"), dry_run=True, now=Clock()))
    assert action["status"] == "dry_run" and not any(op["sent"] for op in action["operations"])
