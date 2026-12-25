"""Roles and the tamper-evident log (E04), the AI cost (E05), and the quality gates (E06)."""
import json

import pytest

from loop import gates
from loop.finops import FinOps
from loop.ops import Ops
from loop.rbac import SSO, Denied, Guard, Ledger
from loop.scenario import start_grc, stop_grc


# ---- sign-in and roles (E04) ----

def test_a_token_cannot_be_forged_or_its_role_changed():
    sso = SSO("secret")
    ticket = sso.sign_in("rowan@lab.local", "analyst")
    assert sso.role_of(ticket) == "analyst"
    changed = {"token": ticket["token"].replace("analyst", "ciso"), "signature": ticket["signature"]}
    with pytest.raises(Denied):
        sso.role_of(changed)
    with pytest.raises(Denied):
        SSO("other").role_of(ticket)  # signed by a different provider


def test_the_guard_allows_and_denies_by_the_table(tmp_path):
    sso = SSO()
    guard = Guard(sso, Ledger(tmp_path / "log.jsonl"))
    assert guard.check(sso.sign_in("a", "operator"), "attack") == "operator"
    with pytest.raises(Denied):
        guard.check(sso.sign_in("a", "operator"), "sign")
    with pytest.raises(Denied):
        guard.check(sso.sign_in("a", "auditor"), "contain")
    assert guard.check(sso.sign_in("a", "auditor"), "export_audit") == "auditor"
    log = Ledger(tmp_path / "log.jsonl").read()
    assert [r["result"] for r in log] == ["allow", "deny", "deny", "allow"]


# ---- tamper-evident log (E04) ----

def test_the_chain_detects_any_change(tmp_path):
    ledger = Ledger(tmp_path / "log.jsonl")
    for n in range(5):
        ledger.add("rowan", "analyst", "contain", "allow", f"action {n}")
    assert ledger.verify() == (True, "the log is intact")

    rows = ledger.read()
    rows[2]["what"] = "changed"
    (tmp_path / "log.jsonl").write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n")
    ok, problem = Ledger(tmp_path / "log.jsonl").verify()
    assert not ok and "changed" in problem


def test_removing_a_line_breaks_the_chain(tmp_path):
    ledger = Ledger(tmp_path / "log.jsonl")
    for n in range(4):
        ledger.add("rowan", "ciso", "sign", "allow", f"d{n}")
    rows = ledger.read()
    del rows[1]
    (tmp_path / "log.jsonl").write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n")
    assert not Ledger(tmp_path / "log.jsonl").verify()[0]


# ---- AI cost (E05) ----

def test_finops_counts_tokens_cost_and_budget():
    f = FinOps(budgets={"blue_brief": 100})
    f.record("blue_brief", 80, 40, 1200)       # 120 tokens, over the 100 budget
    f.record("grc_mapper", 10, 5, 50)
    report = {r["module"]: r for r in f.report()}
    assert report["blue_brief"]["tokens"] == 120 and report["blue_brief"]["over_budget"]
    assert report["grc_mapper"]["over_budget"] is False
    assert f.over_budget() == ["blue_brief"] and f.total_cost() > 0


def test_meter_estimates_when_the_provider_gives_no_usage():
    f = FinOps()
    f.meter("blue_brief", lambda: ("answer text", None), prompt="a" * 400)
    row = f.report()[0]
    assert row["calls"] == 1 and row["tokens"] > 0 and row["estimated"]


# ---- quality gates (E06) ----

def test_gates_pass_only_when_every_number_meets_its_threshold():
    findings = [{"exploit_status": "verified"}, {"exploit_status": "verified"}]
    incidents = [{"explanation": "match evt-1 ... Actions: block_ip x: active."}]
    briefs = [{"generated_by": "llm"}, {"generated_by": "template", "llm_rejected": "cites events that are not there"}]
    rows, released = gates.evaluate(findings, incidents, briefs)
    by = {r["gate"]: r for r in rows}
    assert by["poc_precision"]["pass"] and by["xai_completeness"]["pass"]
    assert by["citation_validity"]["value"] == 0.5 and not by["citation_validity"]["pass"]
    assert not released


def test_an_unverified_finding_fails_the_precision_gate():
    rows, released = gates.evaluate([{"exploit_status": "suspected"}], [], [])
    assert not released and next(r for r in rows if r["gate"] == "poc_precision")["value"] == 0.0


# ---- the whole operational layer on a real run ----

@pytest.fixture(scope="module")
def ops(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ops")
    (folder / "grc").mkdir()
    server, url = start_grc(folder / "grc")
    result = Ops(folder, url, show=lambda *a, **k: None).run()
    result["folder"] = folder
    yield result
    stop_grc(server)


def test_the_run_is_logged_verified_metered_and_gated(ops):
    assert ops["ledger_ok"] and ops["tamper_caught"]
    assert any(r["module"] == "blue_brief" and r["calls"] >= 1 for r in ops["finops"])
    assert ops["total_cost"] > 0
    assert {r["gate"] for r in ops["gates"]} == {"citation_validity", "poc_precision", "xai_completeness"}
    assert ops["released"] and all(r["pass"] for r in ops["gates"])


def test_the_policy_was_enforced_during_the_run(ops):
    assert ("operator", "sign", "denied") in [tuple(p) for p in ops["policy"]]
    assert ("auditor", "export_audit", "allowed") in [tuple(p) for p in ops["policy"]]


def test_the_audit_file_on_disk_still_verifies(ops):
    assert Ledger(ops["folder"] / "audit_chain.jsonl").verify()[0]
