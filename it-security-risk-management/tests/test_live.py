"""Step 3.8: Red findings and Blue incidents change the risk live."""
import copy
import itertools
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.compliance import SAMPLES, Compliance
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.live import NO_EXERCISE, LiveRisk, Rejected
from grc.mapping import Mapper
from grc.registry import Registry
from grc.risk import RiskRegister
from grc.search import SearchIndex

FINDINGS = json.loads((SAMPLES / "red_findings.json").read_text(encoding="utf-8"))
INCIDENTS = json.loads((SAMPLES / "blue_incidents.json").read_text(encoding="utf-8"))
SQLI, IDOR, BOLA, PROMPT, CHAIN = FINDINGS
FIREWALL, DOMAIN, LINUX = INCIDENTS[:3]


@pytest.fixture(scope="module")
def mapper():
    return Mapper(load_frameworks(FRAMEWORKS))


@pytest.fixture
def live(mapper):
    c = Compliance(mapper, Registry(), findings=[], incidents=[])
    return LiveRisk(c, RiskRegister(list(c.risks.values())))


def retest(finding, status):
    i = next(i for i in INCIDENTS if finding["finding_id"] in i["explanation"])
    return i | {"residual_status": status}


def weakness(live, risk_id):
    return tuple(live.scores()[risk_id]["stages"][s]["weakness"] for s in ("planned", "inherent", "residual"))


def sarif(finding):
    """The same shape that the Red project writes."""
    copied = ("finding_id", "exercise_run_id", "target_asset", "stride_category", "mitre_technique_id", "cvss_vector", "chain_steps")
    return {"version": "2.1.0", "runs": [{"results": [{
        "ruleId": finding["cwe_id"], "message": {"text": "proof"},
        "properties": {k: finding[k] for k in copied} | {"verification_method": "boolean_diff"}}]}]}


def test_without_evidence_the_three_stages_are_equal(live):
    for r in live.scores().values():
        assert r["stages"]["planned"] == r["stages"]["inherent"] == r["stages"]["residual"] and not r["evidence"]


def test_a_finding_raises_the_risk_and_a_virtual_patch_lowers_only_the_residual(live):
    [answer] = live.receive_findings(SQLI)
    assert weakness(live, "R-01") == (3, 5, 5)
    [change] = answer["changes"]
    assert change["risk_id"] == "R-01" and change["after"]["inherent"]["score"] > change["before"]["inherent"]["score"]
    live.receive_incident(retest(SQLI, "mitigated"))
    assert weakness(live, "R-01") == (3, 5, 3)


def test_an_exploit_that_needs_an_account_counts_less(live):
    live.receive_findings(BOLA)
    assert weakness(live, "R-02") == (3, 4, 4)
    assert live.scores()["R-02"]["stages"]["inherent"]["level"] == "high"


def test_the_worst_open_problem_decides(live):
    for f in (SQLI, IDOR, CHAIN):
        live.receive_findings(f)
    live.receive_incident(retest(SQLI, "mitigated"))
    assert weakness(live, "R-01") == (3, 5, 5)  # the chain is still open
    live.receive_incident(retest(CHAIN, "mitigated"))
    assert weakness(live, "R-01") == (3, 5, 4)  # the IDOR is still open


@pytest.mark.parametrize("status, left", [("open", 4), ("pending_approval", 4), ("contained", 3), ("mitigated", 2)])
def test_blue_response_to_an_attack(live, status, left):
    live.receive_incident(LINUX | {"residual_status": status})
    assert weakness(live, "R-05") == (2, 4, left)


def test_only_a_real_attack_raises_the_threat(live):
    live.receive_incident(LINUX | {"residual_status": "open"})
    planned = live.register.risks["R-06"]["threat"]
    live.receive_incident(FIREWALL)
    assert live.scores()["R-06"]["stages"]["inherent"]["threat"] == planned
    live.receive_incident(FIREWALL | {"exercise_run_id": NO_EXERCISE})
    assert live.scores()["R-06"]["stages"]["inherent"]["threat"] == 5


def test_order_and_repetition_do_not_matter(mapper):
    results = []
    messages = [("f", SQLI), ("f", BOLA), ("i", retest(SQLI, "mitigated")), ("i", DOMAIN)]
    for order in itertools.permutations(messages):
        c = Compliance(mapper, Registry(), findings=[], incidents=[])
        one = LiveRisk(c, RiskRegister(list(c.risks.values())))
        for kind, m in [*order, *order]:
            one.receive_findings(m) if kind == "f" else one.receive_incident(m)
        assert len(one.history) == 4
        results.append({r: s["stages"] for r, s in one.scores().items()})
    assert all(r == results[0] for r in results)


def test_a_delayed_status_does_not_replace_a_newer_one(live):
    solved = LINUX | {"residual_status": "mitigated", "mttr_sec": LINUX["mttr_sec"] + 60}
    live.receive_incident(solved)
    assert live.receive_incident(LINUX)["status"] == "older than what we know"
    assert live.incidents[-1] == solved


def test_a_time_in_the_future_is_refused(live):
    with pytest.raises(Rejected, match="future"):
        live.receive_incident(LINUX | {"timestamp_utc": "2099-01-01T00:00:00Z"})


def test_a_later_run_replaces_the_same_weakness(live):
    live.receive_findings(SQLI)
    live.receive_incident(retest(SQLI, "mitigated"))
    again = SQLI | {"finding_id": str(uuid.uuid4()), "exercise_run_id": str(uuid.uuid4()), "timestamp_utc": "2026-12-24T10:00:00Z"}
    assert live.receive_findings(again)[0]["status"] == "found again"
    assert len(live.findings) == 1 and weakness(live, "R-01") == (3, 5, 5)  # not re-tested yet
    assert live.receive_findings(SQLI)[0]["status"] == "already known"


@pytest.mark.parametrize("change", [
    {"exploit_status": "unverified"}, {"target_asset": "AST-NONE-01"}, {"cwe_id": "sql"}, {"surprise": 1},
    {"timestamp_utc": "yesterday"}, {"chain_steps": []}])
def test_bad_findings_are_refused(live, change):
    with pytest.raises(Rejected):
        live.receive_findings(SQLI | change)
    assert not live.findings and not live.history


def test_sarif(live):
    [answer] = live.receive_findings(sarif(SQLI))
    assert answer["changes"] and weakness(live, "R-01") == (3, 5, 5)
    unverified = copy.deepcopy(sarif(BOLA))
    del unverified["runs"][0]["results"][0]["properties"]["verification_method"]
    both = sarif(PROMPT)
    both["runs"] += unverified["runs"]
    for bad in (unverified, both, {"version": "2.1.0", "runs": []}, {"version": "1.0", "runs": [{}]},
                {"version": "2.1.0", "runs": [1]}, {"version": "2.1.0", "runs": [{"results": [{"properties": {"verification_method": "x"}}]}]}):
        with pytest.raises(Rejected):
            live.receive_findings(bad)
    assert len(live.findings) == 1  # one bad result refuses the whole document


def test_a_finding_without_a_risk_is_not_hidden(live):
    [answer] = live.receive_findings(SQLI | {"cwe_id": "CWE-1", "chain_steps": [SQLI["chain_steps"][0] | {"cwe_id": "CWE-1"}]})
    assert answer["changes"] == [] and answer["linked_to_a_risk"] is False


def client(tmp_path):
    return TestClient(create_app(frameworks=load_frameworks(FRAMEWORKS), index=SearchIndex(load_frameworks(FRAMEWORKS)),
                                 live_file=tmp_path / "live.json"))


def test_api_keeps_the_evidence_and_updates_the_other_views(tmp_path):
    api = client(tmp_path)
    assert api.get("/api/v1/compliance/drift").json() == []
    assert api.post("/api/v1/findings", json=SQLI).status_code == 201
    assert api.post("/api/v1/findings", json=SQLI).status_code == 200
    assert api.post("/api/v1/findings", json=SQLI | {"exploit_status": "maybe"}).status_code == 422
    assert api.post("/api/v1/findings", json=[SQLI]).status_code == 422
    assert api.post("/api/v1/findings", json=sarif(BOLA)).json()["results"][0]["status"] == "new"
    assert api.post("/api/v1/incidents", json=FIREWALL).status_code == 201
    assert api.post("/api/v1/incidents", json=FIREWALL | {"residual_status": "contained"}).status_code == 200
    assert api.post("/api/v1/incidents", json=FIREWALL | {"mttd_sec": -1}).status_code == 422
    assert "CTL-09" in {d["control_id"] for d in api.get("/api/v1/compliance/drift").json()}
    assert "proven by the Red Team" in {t["status"] for t in api.get("/api/v1/threats/AST-WEB-01").json()}

    before = api.get("/api/v1/risks/live").json()
    restarted = client(tmp_path)
    assert restarted.get("/api/v1/risks/live").json() == before
    assert [h["status"] for h in restarted.get("/api/v1/risks/history").json()] == ["new", "new", "new", "updated"]
    assert restarted.get("/api/v1/risks/live", params={"method": "X"}).status_code == 404
