"""The platform: sign-in, roles, one register for every service, and the same runs as the command line tools.
Docker itself is not needed here."""
import json
import re
import subprocess
import sys
import time
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from loop import GRC, ROOT, dashboard, lab as lab_module
from loop.dashboard import AREAS, Console, create_app
from loop.lab import Lab

OURS = {"x-dashboard": "1"}
VALUES = {"threat": 4, "weakness": 4, "impact": {a: 3 for a in AREAS}, "reason": "seen last month"}


class NoLab(Lab):
    def status(self):
        return {"docker": False, "juice_shop": False, "linux_target": False, "linux_attacker": False}


@pytest.fixture
def console(tmp_path):
    c = Console(tmp_path, NoLab(tmp_path))
    yield c
    c.close()


@pytest.fixture
def app(console):
    return create_app(console)


def sign_in(app, person):
    page = TestClient(app, base_url="http://127.0.0.1", headers=OURS)
    assert page.post("/api/session", json={"person": person}).status_code == 200
    return page


@pytest.fixture
def ciso(app):
    return sign_in(app, "u-ciso")


def wait(page, until, seconds=60):
    for _ in range(seconds * 10):
        job = page.get("/api/state").json()["job"]
        if until(job):
            return job
        time.sleep(0.1)
    raise AssertionError(f"still waiting: {job}")


def run(page, name, approve=None):
    assert page.post(f"/api/jobs/{name}").status_code == 202
    if approve is not None:
        wait(page, lambda j: j["question"])
        assert page.post("/api/jobs/round").status_code == 409  # one job at a time
        assert page.post("/api/answer", json={"approve": approve}).status_code == 200
    job = wait(page, lambda j: not j["running"])
    assert not job["failed"], job["lines"][-1]
    return job


def score(page, risk_id, stage="residual"):
    return next(r["stages"][stage]["score"] for r in page.get("/api/v1/risks/live").json() if r["risk_id"] == risk_id)


# ---------- access ----------

def test_nothing_is_answered_without_a_sign_in(app):
    stranger = TestClient(app, base_url="http://127.0.0.1", headers=OURS)
    assert "Closed Loop" in stranger.get("/").text
    for path in ("/api/state", "/api/risks", "/api/v1/risks/live", "/api/audit"):
        assert stranger.get(path).status_code == 401
    assert stranger.post("/api/jobs/loop").status_code == 401
    stranger.cookies.set("session", "eyJ0b2tlbiI6ICJ7fSIsICJzaWduYXR1cmUiOiAiYSJ9")  # a made-up session
    assert stranger.get("/api/state").status_code == 401


def test_every_role_can_only_do_its_own_work(app, console):
    red, admin = sign_in(app, "u-red"), sign_in(app, "u-admin")
    assert red.post("/api/risks", json={}).status_code == 403
    assert red.post("/api/answer", json={"approve": True}).status_code == 403
    assert red.get("/api/audit").status_code == 403
    assert admin.post("/api/jobs/loop").status_code == 403 and not console.job["running"]
    assert admin.post("/api/v1/something/new", json={}).status_code == 403  # not in the table = refused
    log = admin.get("/api/audit").json()
    assert log["intact"] and [r["result"] for r in log["rows"]].count("deny") == 5


def test_nobody_acts_in_the_name_of_another_person(app):
    owner = sign_in(app, "u-owner-it")
    answer = owner.post("/api/v1/decisions", json={"kind": "treat", "target": "R-01", "strategy": "mitigate", "by": "u-ciso", "reason": "x"})
    assert answer.status_code == 403 and "own name" in answer.json()["detail"]


def test_a_changed_log_is_noticed(ciso, console):
    path = console.access.ledger.path
    path.write_text(path.read_text(encoding="utf-8").replace("u-ciso", "u-red"), encoding="utf-8")
    assert not ciso.get("/api/audit").json()["intact"]


def test_another_website_cannot_press_the_buttons(ciso, console):
    assert ciso.post("/api/jobs/round", headers={"x-dashboard": ""}).status_code == 403
    assert ciso.get("/api/state", headers={"host": "evil.example"}).status_code == 400
    assert not console.job["running"]


# ---------- the pages ----------

def test_every_file_of_the_pages_is_served(ciso):
    for path in (ROOT / "web").rglob("*.js"):
        answer = ciso.get(f"/web/{path.relative_to(ROOT / 'web').as_posix()}")
        assert answer.status_code == 200 and answer.headers["content-type"].startswith("text/javascript")
        for name in re.findall(r'from "\./([\w./-]+)"|from "\.\./([\w./-]+)"', answer.text):
            assert any((folder / (name[0] or name[1])).exists() for folder in (path.parent, path.parent.parent))
    assert "script-src" not in ciso.get("/").headers["content-security-policy"]  # default-src 'self' covers it


# ---------- the register ----------

def test_a_new_risk_reaches_every_page_and_stays_after_a_restart(app, console, tmp_path):
    owner = sign_in(app, "u-owner-it")
    new = {**VALUES, "title": "Customer list copied by a former employee", "assets": ["AST-DC-01"], "owner": "u-owner-it"}
    assert owner.post("/api/risks", json=new).json()["risk_id"] == "R-09"
    assert owner.post("/api/risks", json=new).status_code == 422  # the same title again
    assert owner.get("/api/v1/treatments/R-09").status_code == 200
    assert any(r["risk_id"] == "R-09" for r in owner.get("/api/v1/budget?egp=100000").json()["risks"])
    before = score(owner, "R-09")
    assert owner.post("/api/risks/R-09/assessment", json={**VALUES, "threat": 1}).status_code == 200
    assert score(owner, "R-09") < before
    assert [h["status"] for h in owner.get("/api/v1/risks/history").json()] == ["new", "assessed again"]
    again = Console(tmp_path, NoLab(tmp_path))
    try:
        assert score(sign_in(create_app(again), "u-ciso"), "R-09") == score(owner, "R-09")
    finally:
        again.close()


def test_bad_assessments_are_refused(app):
    owner = sign_in(app, "u-owner-it")
    assert owner.post("/api/risks/R-04/assessment", json={**VALUES, "threat": 9}).status_code == 422
    assert owner.post("/api/risks/R-04/assessment", json={**VALUES, "impact": {}}).status_code == 422
    assert owner.post("/api/risks/R-04/assessment", json={**VALUES, "reason": " "}).status_code == 422
    assert owner.post("/api/risks/R-01/assessment", json=VALUES).status_code == 403  # another owner's risk
    assert owner.get("/api/v1/risks/history").json() == []


def test_an_acceptance_counts_only_with_a_signature(app, ciso):
    owner = sign_in(app, "u-owner-it")
    until = (date.today() + timedelta(days=60)).isoformat()
    asked = owner.post("/api/v1/decisions", json={"kind": "accept", "target": "R-05", "until": until, "by": "u-owner-it", "reason": "planned"}).json()
    sign = {"by": "u-ciso", "passphrase": "long enough", "approve": True, "rationale": "fine"}
    path = f"/api/v1/decisions/{asked['decision_id']}/signature"
    assert ciso.post(path, json=sign).status_code == 403  # no key yet
    assert ciso.post("/api/signers", json={"passphrase": "short"}).status_code == 422
    assert ciso.post("/api/signers", json={"passphrase": "long enough"}).status_code == 201
    assert ciso.post(path, json={**sign, "passphrase": "another one"}).status_code == 403
    assert ciso.post(path, json=sign).json()["state"] == "APPROVED"
    assert ciso.get("/api/v1/decisions").json()[0]["today"] == "valid"


def test_a_recovery_plan_longer_than_the_mtd_is_refused(ciso):
    plan = {"asset_id": "AST-FW-01", "rto": 20, "wrt": 15, "data_copy": 60, "reason": "new spare device"}
    assert ciso.post("/api/plans", json={**plan, "rto": 500}).status_code == 422
    assert ciso.post("/api/plans", json=plan).json()["rpo_met"]
    assert next(p for p in ciso.get("/api/v1/recovery").json() if p["asset_id"] == "AST-FW-01")["rto"] == 20


def test_a_contract_is_checked_and_kept(ciso):
    weak = (GRC / "data" / "samples" / "sla_weak.pdf").read_bytes()
    saved = ciso.post("/api/contracts", data={"supplier": "Demo Hosting", "asset_id": "AST-WEB-01"}, files={"file": ("sla.pdf", weak)})
    assert saved.status_code == 201 and saved.json()["flags"]
    assert ciso.post("/api/contracts", data={"supplier": "Demo Hosting"}, files={"file": ("x.pdf", b"")}).status_code == 422
    assert [c["supplier"] for c in ciso.get("/api/contracts").json()] == ["Demo Hosting"]


# ---------- the exercises ----------

def test_the_closed_loop_changes_the_register_and_waits_for_a_person(app):
    red, analyst = sign_in(app, "u-red"), sign_in(app, "u-soc")
    red.post("/api/jobs/loop")
    wait(red, lambda j: j["question"])
    assert red.post("/api/answer", json={"approve": True}).status_code == 403  # the attacker does not approve the defence
    assert analyst.post("/api/answer", json={"approve": True}).status_code == 200
    assert not wait(red, lambda j: not j["running"])["failed"]
    assert len(red.get("/api/evidence").json()["findings"]) == 5
    assert (score(red, "R-01", "planned"), score(red, "R-01", "inherent"), score(red, "R-01"), score(red, "R-03")) == (48, 61, 54, 28)
    details = red.get(f"/api/runs/{red.get('/api/runs').json()[0]['name']}").json()
    assert any(r["basis"] == "person" and r["by"] == "Demo SOC Analyst" for r in details["journal"])
    assert "Demo SOC Analyst" in red.get(f"/trace/{details['name']}").text


def test_a_refusal_keeps_the_patches_off(ciso):
    job = run(ciso, "loop", approve=False)
    assert any("NOT approved" in line for line in job["lines"])
    assert not any(r["result"] == "blocked" for r in ciso.get(f"/api/runs/{ciso.get('/api/runs').json()[0]['name']}").json()["retest"])


def test_the_round_and_the_assurance_run_use_the_same_register(ciso):
    run(ciso, "round")
    assert score(ciso, "R-01") == 48
    run(ciso, "ops")
    runs = ciso.get("/api/runs").json()
    assert {r["kind"] for r in runs} == {"round", "ops"}
    ops = ciso.get(f"/api/runs/{next(r['name'] for r in runs if r['kind'] == 'ops')}").json()["ops"]
    assert ops["released"] and len(ops["gates"]) == 3
    assert len(ciso.get("/api/evidence").json()["findings"]) == 6  # one of the round, five of the loop, side by side
    assert ciso.get("/api/runs/..%2Fplatform").status_code == 404


def test_a_failed_run_is_shown_as_failed(ciso, monkeypatch):
    def broken(*_):
        raise RuntimeError("the shop does not work")
    monkeypatch.setitem(dashboard.RUNS, "round", ("round_", broken))
    ciso.post("/api/jobs/round")
    job = wait(ciso, lambda j: not j["running"])
    assert job["failed"] and "the shop does not work" in job["lines"][-1]
    assert ciso.get("/api/runs").json() == []


# ---------- the Docker lab ----------

def test_the_linux_attack_becomes_one_incident_in_the_register(app, console, tmp_path, monkeypatch):
    """The actions that live.py leaves behind, with a new incident id at every look."""
    why = ["10 failed SSH passwords from 10.10.0.66 on AST-LNX-01 in 18 s"]
    rows = [{"id": f"A{n}", "intent": intent, "target": target, "status": "active", "technique": technique, "asset": "AST-LNX-01", "why": why,
             "incidents": [f"old-{n}"], "alert_time": "2026-12-20T10:00:00Z", "executed_at": "2026-12-20T10:00:20Z",
             "history": [{"at": "2026-12-20T10:00:10Z"}]}
            for n, (intent, target, technique) in enumerate([("block_ip", "10.10.0.66", "T1110.001"), ("isolate_host", "AST-LNX-01", "T1053.003")])]
    (tmp_path / "blue" / "out").mkdir(parents=True)
    (tmp_path / "blue" / "out" / "live_actions.json").write_text(json.dumps(rows), encoding="utf-8")
    monkeypatch.setattr(dashboard, "BLUE", tmp_path / "blue")
    monkeypatch.setattr(console.lab, "blue", lambda show: None)
    soc = sign_in(app, "u-soc")
    run(soc, "lab_blue")
    incident, = soc.get("/api/evidence").json()["incidents"]
    assert (incident["containment_action"], incident["residual_status"]) == ("isolate_host", "contained")
    assert (score(soc, "R-05", "planned"), score(soc, "R-05", "inherent"), score(soc, "R-05")) == (26, 35, 31)


def test_the_lab_uses_the_projects_own_commands(tmp_path, monkeypatch):
    commands = []

    def fake(command, folder):
        commands.append((folder.name, " ".join(command[1:])))
        print_what = "Now start the attack" if "live.py" in command else "done"
        code = f"import time; print({print_what!r}, flush=True); time.sleep({30 if 'live.py' in command else 0})"
        return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    monkeypatch.setattr(lab_module, "start_process", fake)
    lines, began = [], time.time()
    Lab(tmp_path).jobs(lines.append)["lab_blue"]()
    assert [c[1] for c in commands] == ["compose up -d --force-recreate target attacker", "live.py --follow out/lab --apply",
                                        "compose exec -T attacker bash /attack.sh"]
    assert any("Attacker" in line for line in lines) and time.time() - began < 25  # the watcher is stopped at the end


def test_a_missing_docker_is_a_failure_with_a_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(lab_module, "start_process", lambda command, folder: subprocess.Popen(
        [sys.executable, "-c", "raise SystemExit(1)"], stdout=subprocess.PIPE, text=True))
    with pytest.raises(RuntimeError, match="Docker Desktop"):
        Lab(tmp_path).jobs(lambda text: None)["lab_down"]()


def test_a_lab_attack_that_could_not_run_is_not_called_finished(tmp_path, monkeypatch):
    lab = Lab(tmp_path)
    monkeypatch.setattr(lab, "_shop_up", lambda show: None)

    def run_py(show, command, folder):
        (out := Path(command[-1])).mkdir()
        (out / "run_summary.json").write_text('{"attempts": {"error": 1}}', encoding="utf-8")
    monkeypatch.setattr(lab, "_do", run_py)
    with pytest.raises(RuntimeError, match="playwright install"):
        lab.red(lambda text: None)
