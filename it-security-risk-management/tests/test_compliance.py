"""Step 3.5: gaps, drift and traceability."""
import copy
import json

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.compliance import SAMPLES, Compliance, framework_key
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.mapping import Mapper
from grc.registry import ROOT, Registry
from grc.search import SearchIndex

CONTROLS = json.loads((ROOT / "data" / "controls.json").read_text(encoding="utf-8"))["controls"]
FINDINGS = json.loads((SAMPLES / "red_findings.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def frameworks():
    return load_frameworks(FRAMEWORKS)


def build(frameworks, change=None, **data):
    """change: {control id: new fields}, to see what a better or worse control does."""
    controls = copy.deepcopy(CONTROLS)
    for c in controls:
        c.update((change or {}).get(c["control_id"], {}))
    return Compliance(Mapper(frameworks), Registry(), controls=controls, **data)


def status(compliance, req_id):
    result = compliance.assess(compliance.mapper.requirement(req_id))
    return result["status"], result["missing"]


def test_asset_labels_match_the_framework_ids(frameworks):
    used = {framework_key(s) for a in Registry().assets.values() for s in a["applicable_standards"]}
    assert used == {"PCIDSS", "GDPR", "PDPL", "ISO27001", "ISO42001", "NIST80053"} and used <= set(frameworks)


def test_one_control_is_enough_for_one_framework_and_not_for_another(frameworks):
    c = build(frameworks)
    assert status(c, "ISO27001:A.5.18") == ("met", [])
    assert status(c, "PCIDSS:7.2.4") == ("partly met", ["time: at least every six months (ours: at least every 12 months)"])
    row = next(r for r in c.nuances() if r["control_id"] == "CTL-02")
    assert [r["req_id"] for r in row["not_enough_for"]] == ["PCIDSS:7.2.4"]


def test_a_better_control_closes_the_gap(frameworks):
    text = "Access rights shall be granted, reviewed, changed and removed, with a review at least every three months."
    assert status(build(frameworks, {"CTL-02": {"text": text}}), "PCIDSS:7.2.4") == ("met", [])


def test_a_control_must_cover_the_assets_of_the_framework(frameworks):
    missing = "not applied to AST-FW-01"
    assert missing in status(build(frameworks), "ISO27001:A.8.13")[1]
    better = build(frameworks, {"CTL-15": {"not_applicable": {"AST-FW-01": "restored from the vendor"}}})
    assert missing not in status(better, "ISO27001:A.8.13")[1]


def test_nothing_is_called_met_when_the_engine_sees_no_duty(frameworks):
    assert status(build(frameworks), "GDPR:Art. 5(2)")[0] == "check by hand"
    assert status(build(frameworks), "GDPR:Art. 20")[0] == "not met"


def test_a_verified_attack_causes_drift_and_no_attack_means_no_drift(frameworks):
    assert status(build(frameworks), "PCIDSS:7.2.1")[0] == "drift"
    assert status(build(frameworks, findings=[]), "PCIDSS:7.2.1") == ("met", [])
    assert build(frameworks, findings=[]).drift() == []


def test_an_attack_on_the_chatbot_does_not_touch_the_payment_standard(frameworks):
    bot = [f for f in FINDINGS if f["target_asset"] == "AST-BOT-01"]
    c = build(frameworks, findings=bot)
    clauses = [x for row in c.drift() for x in row["clauses"]]
    assert "GDPR:Art. 32" in clauses and not [x for x in clauses if x.startswith("PCIDSS")]


def test_blue_team_result_is_shown_next_to_the_red_finding(frameworks):
    now = {e["what"]: e["now"] for e in build(frameworks).evidence("CTL-01")}
    assert now["IDOR: a user can read another user's basket"] == "still open"
    assert "virtual patch" in now["IDOR reads another user's basket"]


def test_trace_goes_from_the_clause_to_the_risk(frameworks):
    t = build(frameworks).trace("PCIDSS:6.2.4")
    link = t["chain"][0]
    assert (t["status"], link["control_id"], link["policy"]["policy_id"]) == ("drift", "CTL-09", "POL-DEV")
    assert link["evidence"][0]["id"] in {f["finding_id"] for f in FINDINGS}
    assert "R-01" in [r["risk_id"] for r in link["risks"]] and link["missing_links"] == []
    assert "no Red or Blue evidence yet" in build(frameworks).trace("PCIDSS:4.2.1")["chain"][0]["missing_links"]


def test_every_control_is_linked_to_a_risk(frameworks):
    c = build(frameworks)
    linked = {x for r in c.risks.values() for x in r["controls"]}
    assert set(c.controls) == linked


def test_bad_data_stops_the_platform_with_a_reason(frameworks):
    unverified = [FINDINGS[0] | {"exploit_status": "suspected"}]
    with pytest.raises(ValueError, match="verified"):
        build(frameworks, findings=unverified)
    with pytest.raises(ValueError, match="CTL-01: unknown asset AST-X"):
        build(frameworks, {"CTL-01": {"assets": ["AST-X"]}})
    with pytest.raises(ValueError, match="unknown clause GDPR:Art. 999"):
        build(frameworks, {"CTL-01": {"also_meets": ["GDPR:Art. 999"]}})


def test_api(frameworks):
    client = TestClient(create_app(frameworks=dict(frameworks), index=SearchIndex(frameworks)))
    assert len(client.get("/api/v1/compliance/gaps", params={"framework": "PCIDSS"}).json()) == 30
    assert client.get("/api/v1/compliance/gaps", params={"framework": "XX"}).status_code == 404
    assert [r["control_id"] for r in client.get("/api/v1/compliance/drift").json()] == ["CTL-01", "CTL-09", "CTL-10"]
    assert client.get("/api/v1/trace", params={"clause": "PCIDSS:6.2.4"}).json()["chain"]
    assert client.get("/api/v1/trace", params={"clause": "PCIDSS:99"}).status_code == 404
