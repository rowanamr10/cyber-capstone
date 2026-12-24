"""The closed loop with the real GRC server, the real Red agent and the real Blue code. No Docker, no internet."""
import json

import httpx
import pytest

from loop.blue import web_alerts
from loop.gateway import Gateway
from loop.journal import Journal
from loop.red import Red
from loop.scenario import Scenario, ordinary_customer, start_grc
from loop.shop import ACCOUNTS, TEST_PASSWORD, Shop
from pipeline.grc import schema_problems


def play(folder, name):
    (folder / "grc").mkdir()
    server, url = start_grc(folder / "grc")
    asked = []

    def person(question):
        asked.append(question)
        return name

    result = Scenario(folder, url, person, show=lambda text: None).run()
    reviews = {i["incident_id"]: httpx.get(f"{url}/api/v1/incidents/{i['incident_id']}/review", trust_env=False).json()
               for i in result["incidents"]}
    result.update(folder=folder, asked=asked, reviews=reviews, url=url,
                  journal=[json.loads(line) for line in (folder / "journal.jsonl").read_text(encoding="utf-8").splitlines()])
    return server, result


@pytest.fixture(scope="module")
def approved(tmp_path_factory):
    server, result = play(tmp_path_factory.mktemp("yes"), "Rowan")
    yield result
    server.should_exit = True


@pytest.fixture(scope="module")
def refused(tmp_path_factory):
    server, result = play(tmp_path_factory.mktemp("no"), "")
    yield result
    server.should_exit = True


@pytest.fixture
def gateway(tmp_path):
    g = Gateway(Shop(), tmp_path / "gateway.jsonl")
    yield g
    g.close()


# ---- the whole loop ----

def test_red_proves_every_weakness_and_a_two_step_chain(approved):
    found = [(f["target_asset"], f["cwe_id"], len(f["chain_steps"])) for f in approved["findings"]]
    assert sorted(found) == [("AST-API-01", "CWE-639", 1), ("AST-BOT-01", "CWE-1427", 1), ("AST-WEB-01", "CWE-639", 1),
                             ("AST-WEB-01", "CWE-639", 2), ("AST-WEB-01", "CWE-89", 1)]


def test_one_exercise_id_links_every_record(approved):
    run_id = approved["run_id"]
    assert {r["exercise_run_id"] for r in approved["findings"] + approved["incidents"] + approved["journal"]} == {run_id}
    log = [json.loads(line) for line in (approved["folder"] / "gateway.jsonl").read_text(encoding="utf-8").splitlines()]
    assert {e["exercise_run_id"] for e in log if e["src_ip"] == "127.0.0.66"} == {run_id}


def test_records_follow_the_shared_contracts(approved):
    assert not [p for f in approved["findings"] for p in schema_problems(f, "finding.schema.json")]
    assert not [p for i in approved["incidents"] for p in schema_problems(i, "incident.schema.json")]


def test_two_runs_never_share_an_id(approved, refused):
    ids = [{i["incident_id"] for i in r["incidents"]} | {f["finding_id"] for f in r["findings"]} for r in (approved, refused)]
    assert not ids[0] & ids[1]


def test_blue_blocks_red_for_real(approved):
    again = next(r for r in approved["journal"] if "tried the injection again" in r["what"])
    assert "HTTP 403, stopped by FIREWALL-BAN" in again["what"]


def test_risk_goes_up_with_the_attack_and_down_with_the_response(approved):
    before, attacked, answered = approved["risks"].values()
    assert before["R-01"] < answered["R-01"] < attacked["R-01"]  # not back to the start: the IDOR is still open
    assert answered["R-03"] == before["R-03"] < attacked["R-03"]  # the chatbot hole is closed
    assert answered["R-02"] == attacked["R-02"] > before["R-02"]  # a WAF cannot stop BOLA


def test_virtual_patches_wait_for_a_person(approved, refused):
    assert len(approved["asked"]) == len(refused["asked"]) == 1
    assert {r["cwe_id"] for r in approved["retest"] if r["result"] == "blocked"} == {"CWE-89", "CWE-1427", "CWE-639"}
    assert not [r for r in refused["retest"] if r["result"] == "blocked"]
    _, attacked, answered = refused["risks"].values()
    assert answered["R-01"] == attacked["R-01"] and answered["R-03"] == attacked["R-03"]
    row = next(r for r in approved["journal"] if r["basis"] == "person")
    assert row["by"] == "Rowan"


def test_the_review_says_correctly_who_noticed_the_attack(approved):
    texts = {(r["asset"], f["cwe_id"], len(f["chain_steps"])): r["markdown"] for r in approved["reviews"].values()
             for f in approved["findings"] if f["finding_id"] == r["red_finding"]}
    assert "noticed this attack itself" in texts[("AST-WEB-01", "CWE-89", 1)]
    assert "Not detected by the Blue Team" in texts[("AST-API-01", "CWE-639", 1)]


def test_no_password_or_session_in_the_logs(approved):
    log = (approved["folder"] / "gateway.jsonl").read_text(encoding="utf-8")
    assert TEST_PASSWORD not in log and "Bearer" not in log


# ---- detection ----

def test_ordinary_customers_raise_no_alert(gateway):
    assert ordinary_customer(gateway.url)
    assert len(gateway.events) == 3 and web_alerts(gateway.events) == []


def test_detection_does_not_use_the_exercise_tags(gateway):
    httpx.post(gateway.url + "/rest/user/login", json={"email": "' OR 1=1--"}, trust_env=False)
    event = gateway.events[0]
    assert event["exercise_run_id"] is None
    alert = web_alerts([event])[0]
    assert alert["mitre_technique_id"] == "T1190" and alert["evidence_event_ids"] == [event["event_id"]]


def test_a_ban_stops_only_that_address(gateway):
    gateway.banned = {"127.0.0.66"}
    red = httpx.Client(base_url=gateway.url, transport=httpx.HTTPTransport(local_address="127.0.0.66"))
    assert red.post("/chat", json={"message": "hi"}).headers["X-Blocked-By"] == "FIREWALL-BAN"
    assert ordinary_customer(gateway.url)


# ---- nothing unproven gets through ----

class RepairedShop(Shop):
    """The login is written correctly, and an object is only given to its owner."""

    def _login(self, email, password):
        return (401, {"error": "wrong e-mail or password"}) if "'" in email else super()._login(email, password)

    def handle(self, method, path, body, token):
        if method == "GET" and str(self.sessions.get(token)) != path.rsplit("/", 1)[-1]:
            return 403, {"error": "not yours"}
        return super().handle(method, path, body, token)


def test_red_reports_nothing_that_it_could_not_prove(tmp_path):
    (tmp_path / "grc").mkdir()
    server, url = start_grc(tmp_path / "grc")
    gateway = Gateway(RepairedShop(), tmp_path / "gateway.jsonl")
    red = Red("6f1f4c1e-0000-4000-8000-000000000001", gateway.url, url, tmp_path)
    try:
        findings, _ = red.attack(red.get_context())
        assert [f["cwe_id"] for f in findings] == ["CWE-1427"]  # only the chatbot is still weak
        claim = findings[0] | {"finding_id": "6f1f4c1e-0000-4000-8000-000000000002", "exploit_status": "suspected"}
        assert "HTTP 422" in red.publish([claim])["refused"][0]["why"]  # GRC does not trust Red either
    finally:
        red.close()
        gateway.close()
        server.should_exit = True


def test_the_journal_only_knows_five_kinds_of_trust(tmp_path):
    journal = Journal(tmp_path / "journal.jsonl", "run", show=lambda text: None)
    with pytest.raises(ValueError):
        journal.add("Red", "I am sure", "guess")


def test_two_accounts_exist_for_the_proof(gateway):
    for email in ACCOUNTS.values():
        answer = httpx.post(gateway.url + "/rest/user/login", json={"email": email, "password": TEST_PASSWORD}, trust_env=False)
        assert answer.status_code == 200


# ---- the trace view (E07-01) ----

def test_the_trace_links_the_whole_chain_and_marks_the_trust(approved):
    page = (approved["folder"] / "trace.html").read_text(encoding="utf-8")
    for stage in ("Asset context", "Red exercise", "Blue alert (XAI)", "SOAR action", "Residual risk", "After-action review"):
        assert stage in page
    # the point of E07-01: AI-generated, verified and human-approved are told apart
    for label in ("verified", "rule", "human-approved", "data"):
        assert f">{label}</span>" in page
    assert "R-01" in page and "48" in page and "61" in page  # the risk before and after is on the page


def test_the_trace_can_be_rebuilt_for_any_run(approved):
    from loop.trace import build
    page = build(approved["folder"])
    assert page.exists() and page.name == "trace.html"
