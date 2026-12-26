"""The combined dashboard: the same runs, started and approved from the page. Docker itself is not needed here."""
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from loop import dashboard, lab as lab_module
from loop.dashboard import Console, create_app
from loop.lab import Lab
from loop.scenario import start_grc

OURS = {"x-dashboard": "1"}


class NoLab(Lab):
    def status(self):
        return {"docker": False, "juice_shop": False, "linux_target": False, "linux_attacker": False}


@pytest.fixture
def console(tmp_path):
    c = Console(tmp_path, NoLab(tmp_path))
    yield c
    c.close()


@pytest.fixture
def page(console):
    return TestClient(create_app(console), base_url="http://127.0.0.1")


def wait(page, until, seconds=60):
    for _ in range(seconds * 10):
        state = page.get("/api/state").json()
        if until(state["job"]):
            return state
        time.sleep(0.1)
    raise AssertionError(f"still waiting: {state['job']}")


def run(page, name, answer=None):
    assert page.post(f"/api/jobs/{name}", headers=OURS).status_code == 202
    if answer is not None:
        wait(page, lambda j: j["question"])
        assert page.post("/api/jobs/round", headers=OURS).status_code == 409  # one job at a time
        assert page.post("/api/answer", json={"name": answer}, headers=OURS).status_code == 200
    state = wait(page, lambda j: not j["running"])
    assert not state["job"]["failed"], state["job"]["lines"][-1]
    return state


def score(state, risk_id):
    return next(r["stages"]["residual"]["score"] for r in state["grc"]["risks"] if r["risk_id"] == risk_id)


def test_the_page_opens_before_any_run(page):
    assert "Integrated cybersecurity platform" in page.get("/").text
    assert page.get("/app.js").status_code == page.get("/style.css").status_code == 200
    assert page.get("/trace").status_code == 404
    assert page.get("/api/state").json()["run"] is None


def test_the_closed_loop_waits_for_the_person_on_the_page(page):
    state = run(page, "loop", answer="Rowan")
    assert len(state["red"]["findings"]) == 5 and len(state["blue"]["incidents"]) == 2
    assert (score(state, "R-01"), score(state, "R-03")) == (54, 28)
    trace = page.get("/trace").text
    assert "Rowan" in trace and "human-approved" in trace


def test_a_refusal_keeps_the_patches_off(page):
    state = run(page, "loop", answer="")
    assert any("NOT approved" in line for line in state["job"]["lines"])
    assert not any(r["result"] == "blocked" for r in state["blue"]["retest"])


def test_the_round_and_the_operations_run(page, console, tmp_path):
    state = run(page, "round")
    assert state["run"].startswith("round_") and score(state, "R-01") == 48
    state = run(page, "ops")
    assert state["ops"]["released"] and len(state["ops"]["gates"]) == 3
    again = Console(tmp_path, NoLab(tmp_path))  # after a restart the newest run is still there, with its evidence
    try:
        assert again.state()["run"] == state["run"] and len(again.state()["red"]["findings"]) == 5
    finally:
        again.close()


def test_the_page_can_read_while_a_run_replaces_the_grc_server(page, console, tmp_path, monkeypatch):
    run(page, "round")
    (tmp_path / "next").mkdir()
    server, url = start_grc(tmp_path / "next")
    asked, real, answers = threading.Event(), dashboard.httpx.get, []

    def slow(*args, **kwargs):
        asked.set()
        time.sleep(1)  # the run ends exactly now
        return real(*args, **kwargs)
    monkeypatch.setattr(dashboard.httpx, "get", slow)
    reader = threading.Thread(target=lambda: answers.append(console.state()))
    reader.start()
    asked.wait()
    console._switch(server, url, console.folder)
    reader.join()
    assert answers and answers[0]["grc"]["risks"]


def test_a_failed_run_is_shown_as_failed_and_the_last_good_run_stays(page, console, monkeypatch):
    good = run(page, "round")["run"]

    def broken(*_):
        raise RuntimeError("the shop does not work")
    monkeypatch.setitem(dashboard.RUNS, "round", ("round_x", broken))
    page.post("/api/jobs/round", headers=OURS)
    state = wait(page, lambda j: not j["running"])
    assert state["job"]["failed"] and "the shop does not work" in state["job"]["lines"][-1]
    assert state["run"] == good


def test_another_website_cannot_press_the_buttons(page, console):
    assert page.post("/api/jobs/round").status_code == 403
    assert page.get("/api/state", headers={"host": "evil.example"}).status_code == 400
    assert page.post("/api/jobs/format_disk", headers=OURS).status_code == 404
    assert not console.job["running"]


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
