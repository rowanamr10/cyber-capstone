"""Step 3.11: one workspace per role, the action log and the evaluation."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from evaluate import compare_optimizer, greedy, report
from grc.api import create_app
from grc.compliance import SAMPLES
from grc.dashboard import ROLES, WORKS_AS
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.mapping import Mapper
from grc.registry import ROOT, Registry
from grc.search import SearchIndex
from grc.signoff import Signers
from grc.workspace import build

SECRET = "only-for-this-test"
WEB = ROOT / "web"


@pytest.fixture(scope="module")
def frameworks():
    return load_frameworks(FRAMEWORKS)


@pytest.fixture
def client(frameworks, tmp_path):
    return TestClient(create_app(Registry(), dict(frameworks), SearchIndex(frameworks), tmp_path, tmp_path / "reviews.json",
                                 tmp_path / "live.json", tmp_path / "governance"))


def view(client, role):
    return client.get(f"/api/v1/workspaces/{role}").json()


def log(client):
    return view(client, "admin")["audit"]


def finding():
    return json.loads((SAMPLES / "red_findings.json").read_text(encoding="utf-8"))[0]


def test_every_role_has_its_own_workspace(client):
    views = {role: view(client, role) for role in ROLES}
    assert len({frozenset(v) for v in views.values()}) == 4
    assert client.get("/api/v1/workspaces/visitor").status_code == 404
    for role, v in views.items():
        assert v["people"] and {p["role"] for p in v["people"]} <= set(WORKS_AS[role])


def test_red_does_not_see_values_owners_or_budget(client):
    text = json.dumps(view(client, "red"))
    assert not [word for word in ("value_egp", "owner\"", "ale", "decisions", "breaches") if f'"{word}' in text]
    assert "treatments" not in view(client, "soc") and "decisions" not in view(client, "soc")


def test_a_red_finding_moves_the_risk_that_the_ciso_sees(client):
    before = {r["risk_id"]: r["stages"] for r in view(client, "ciso")["risks"]}["R-01"]
    assert before["planned"] == before["residual"]
    client.post("/api/v1/findings", json=finding())
    after = {r["risk_id"]: r["stages"] for r in view(client, "ciso")["risks"]}["R-01"]
    assert after["residual"]["score"] > before["residual"]["score"] and after["planned"] == before["planned"]
    assert [f["now"] for f in view(client, "red")["findings"]] == ["not re-tested yet"]


def test_an_attack_that_only_red_saw_has_no_times(client):
    for f in json.loads((SAMPLES / "red_findings.json").read_text(encoding="utf-8")):
        client.post("/api/v1/findings", json=f)
    for i in json.loads((SAMPLES / "blue_incidents.json").read_text(encoding="utf-8")):
        client.post("/api/v1/incidents", json=i)
    rows = view(client, "soc")["incidents"]
    assert [] in [r["times"] for r in rows] and any(len(r["times"]) == 3 for r in rows)


def test_every_action_is_logged_also_the_refused_ones(client):
    client.get("/api/v1/risks")  # reading is not an action
    assert log(client) == []
    client.post("/api/v1/findings", json=finding(), headers={"X-Workspace": "red", "X-Person": "u-red"})
    client.post("/api/v1/findings", json={"wrong": 1})
    client.post("/api/v1/breaches", content="not json", headers={"Content-Type": "application/json"})
    client.post("/api/v1/breaches", json={"asset_id": "AST-WEB-01", "what": "x", "by": "nobody"})
    rows = log(client)[::-1]
    assert [(r["source"], r["person"], r["result"]) for r in rows] == [
        ("Red operator", "u-red", 201), ("API", "not given", 422), ("API", "not given", 422), ("API", "nobody", rows[3]["result"])]
    assert rows[3]["result"] >= 400 and rows[0]["action"] == "POST /api/v1/findings"


def test_the_log_never_holds_a_passphrase_or_a_text(client, tmp_path):
    ask = {"kind": "accept", "target": "R-03", "by": "u-owner-shop", "reason": "a private reason", "until": "2027-06-30"}
    number = client.post("/api/v1/decisions", json=ask).json()["decision_id"]
    waiting = next(d for d in view(client, "ciso")["decisions"] if d["decision_id"] == number)
    assert waiting["today"] == "waiting" and waiting["may_sign"] == ["u-ciso"]
    answer = {"by": "u-ciso", "passphrase": SECRET, "approve": True, "rationale": "a private rationale"}
    client.post(f"/api/v1/decisions/{number}/signature", json=answer)
    text = (tmp_path / "governance" / "audit.jsonl").read_text(encoding="utf-8")
    assert "signature" in text and SECRET not in text and "private" not in text


def test_a_name_cannot_add_a_false_line_to_the_log(client):
    client.post("/api/v1/breaches", json={"asset_id": "x", "what": "x", "by": 'a"}\n{"utc": "false"' + "b" * 500})
    assert len(log(client)) == 1 and len(log(client)[0]["person"]) == 60


def test_the_page_is_served_and_loads_only_our_own_files(client):
    page = client.get("/")
    assert page.status_code == 200 and "default-src 'self'" in page.headers["content-security-policy"]
    for name in re.findall(r'(?:src|href)="([^"]+)"', page.text):
        assert client.get(f"/{name}").status_code == 200
    assert client.get("/docs").status_code == 200 and client.get("/../serve.py").status_code == 404
    assert not re.search(r"https?://", page.text + (WEB / "app.js").read_text(encoding="utf-8"))


def test_the_page_never_writes_html_from_data():
    script = (WEB / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", script)


def test_the_page_offers_only_workspaces_that_exist():
    block = re.search(r"const WORKSPACES = \{(.*?)\}", (WEB / "app.js").read_text(encoding="utf-8"))[1]
    assert set(re.findall(r"(\w+): \"", block)) == set(ROLES)


def test_the_exact_search_is_never_worse_than_the_greedy_choice(frameworks, tmp_path):
    treatment = build(Mapper(frameworks), Registry(), folder=tmp_path).treatment
    result = compare_optimizer(treatment)
    assert result["worse"] == 0 and result["better"] > 0 and result["largest_gain"] > 0
    assert greedy(treatment, 0) == 0


def test_the_report_of_the_evaluation_has_every_result():
    text = report({"mapping": {k: 1 for k in ("related found", "related", "wrongly linked", "pairs", "exact", "conflicts", "conflicts found")},
                   "duties": {"right": 45, "wrong": 0, "all": 49}, "search": {"keywords only": (4, 8)}, "different": ["a - b"],
                   "optimizer": {"budgets": 3, "better": 1, "worse": 0, "largest_gain": 10, "at_budget": 5}, "times": {"Page": (1.2, 3.4)}})
    assert all(x in text for x in ("45 of 49, 0 wrong", "4 of 8", "| Page | 1 | 3 |", "- a - b"))


def test_a_fresh_start_keeps_the_signed_review_of_an_old_incident(client, frameworks, tmp_path):
    incidents = json.loads((SAMPLES / "blue_incidents.json").read_text(encoding="utf-8"))
    client.post("/api/v1/incidents", json=incidents[0])
    Signers(Registry().people, tmp_path / "governance").register("u-ciso", SECRET)
    ask = {"kind": "review", "target": incidents[0]["incident_id"], "by": "u-soc", "reason": "complete"}
    client.post("/api/v1/decisions", json=ask)
    signed = client.post("/api/v1/decisions/D-0001/signature", json={"by": "u-ciso", "passphrase": SECRET, "approve": True, "rationale": "ok"})
    assert signed.status_code == 200 and client.post("/api/v1/decisions", json=ask).status_code == 201

    fresh = TestClient(create_app(Registry(), dict(frameworks), SearchIndex(frameworks), tmp_path, tmp_path / "reviews.json",
                                  tmp_path / "live2.json", tmp_path / "governance"))
    for role in ROLES:
        assert fresh.get(f"/api/v1/workspaces/{role}").status_code == 200
    assert [d["today"] for d in view(fresh, "ciso")["decisions"]] == ["REVIEW NEEDED: this incident is not in the register now", "waiting"]
    assert fresh.get("/api/v1/policies/POL-ACCESS/2").status_code == 200
    answer = {"by": "u-ciso", "passphrase": SECRET, "rationale": "old"}
    assert fresh.post("/api/v1/decisions/D-0002/signature", json=answer | {"approve": True}).status_code == 422
    assert fresh.post("/api/v1/decisions/D-0002/signature", json=answer | {"approve": False}).status_code == 200
    fresh.post("/api/v1/incidents", json=incidents[0])  # the same incident is back, so the signature counts again
    assert view(fresh, "ciso")["decisions"][0]["today"] == "valid"
