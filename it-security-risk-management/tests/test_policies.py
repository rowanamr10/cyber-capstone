"""Step 3.6: policy documents in three tiers and the AI model register."""
import json
import re
import sys
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from grc.ai_models import CHECKS, ModelRegister
from grc.api import create_app
from grc.compliance import Compliance
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.llm import draft_procedure
from grc.mapping import Mapper
from grc.policies import PolicyWriter, check_tier, load_procedures
from grc.registry import Registry
from grc.search import SearchIndex


@pytest.fixture(scope="module")
def compliance():
    return Compliance(Mapper(load_frameworks(FRAMEWORKS)), Registry())


@pytest.fixture(scope="module")
def writer(compliance):
    return PolicyWriter(compliance)


def results(register, model_id):
    return {c["check"]: c["result"] for c in register.check(model_id)}


def test_every_topic_has_three_linked_documents(writer, tmp_path):
    paths = writer.save_all(tmp_path)
    assert len(paths) == 33 and all("DRAFT" in p.read_text(encoding="utf-8") for p in paths)
    assert "Carried out by: STD-ACCESS" in writer.write("POL-ACCESS", 1)
    assert "Carries out: POL-ACCESS" in writer.write("POL-ACCESS", 2) and "SOP-ACCESS" in writer.write("POL-ACCESS", 2)
    assert "Carries out: STD-ACCESS" in writer.write("POL-ACCESS", 3)


def test_the_tiers_are_really_different(writer):
    policy, standard, procedure = (writer.write("POL-ACCESS", t) for t in (1, 2, 3))
    commitments = policy.split("## What we commit to")[1].split("##")[0]
    assert not re.search(r"\d", commitments)
    assert "12 months" in standard and "PCIDSS:7.2.4" in standard
    assert "\n1. " in procedure and "Who:" in procedure and "\n1. " not in standard


def test_check_tier_refuses_the_wrong_content():
    assert check_tier(1, ["Passwords have 12 characters."]) and not check_tier(1, ["Access follows the job."])
    assert check_tier(2, ["We like security."]) and not check_tier(2, ["Logs shall be kept for 12 months."])
    good = {"who": "Admin", "when": "daily", "steps": ["Open it.", "Check it.", "Close it."], "record": "note"}
    assert not check_tier(3, good)
    assert check_tier(3, good | {"steps": ["Open it."]}) and check_tier(3, good | {"record": ""})
    assert check_tier(3, good | {"steps": ["Logs shall be kept.", "b", "c"]})


def test_a_gap_becomes_a_required_change_in_the_standard(writer):
    assert "- [ ] time: at least every six months (ours: at least every 12 months). Asked by PCIDSS:7.2.4" in \
        writer.write("POL-ACCESS", 2)


def test_a_control_without_a_procedure_is_an_error(compliance):
    procedures = load_procedures()
    del procedures["CTL-05"]
    with pytest.raises(ValueError, match="CTL-05: no who"):
        PolicyWriter(compliance, procedures)


def test_every_question_about_a_model_answers_a_real_clause(compliance):
    for _, _, clauses, _ in CHECKS:
        for clause in clauses:
            compliance.mapper.requirement(clause)


def test_every_claim_is_still_proven_by_our_code(compliance):
    register = compliance.models
    claims = [(i, k, v) for i, m in register.models.items() for k, v in m.items() if isinstance(v, dict) and "file" in v]
    assert len(claims) > 25
    assert [(i, k) for i, k, v in claims if not register.proven(v)] == []


def test_a_claim_fails_when_the_code_no_longer_proves_it(compliance, tmp_path):
    register = ModelRegister(compliance.registry.people, repository=tmp_path)  # a repository without our code
    assert results(register, "AI-RED-01")["privileges"] == "gap"


def test_model_checks_find_the_real_problems(compliance):
    register = compliance.models
    assert set(register.models) >= {"AI-RED-01", "AI-BLUE-01", "AI-BLUE-02", "AI-BLUE-03"}
    assert results(register, "AI-BLUE-01")["minimisation"] == "ok"
    summary = results(register, "AI-BLUE-03")  # sends user names to an outside provider
    assert (summary["minimisation"], summary["transfer"], summary["injection"]) == ("gap", "gap", "ok")
    bot = results(register, "AI-SHOP-01")
    assert (bot["attacks"], bot["injection"]) == ("gap", "gap")
    fixed = ModelRegister(compliance.registry.people, findings=[])
    assert results(fixed, "AI-SHOP-01")["attacks"] == "ok"


def test_iso_42001_uses_the_register(compliance):
    result = compliance.assess(compliance.mapper.requirement("ISO42001:A.6.2.6"))
    assert result["status"] == "partly met" and result["missing"][0].startswith("AI-SHOP-01")
    assert "AI-RED-01" in result["ai_models"]


def test_a_model_without_an_owner_is_refused(compliance):
    model = dict(compliance.models.models["AI-RED-01"], owner="nobody")
    with pytest.raises(ValueError, match="unknown owner"):
        ModelRegister(compliance.registry.people, models=[model])


def test_llm_draft_is_returned_and_failure_is_explained(monkeypatch):
    draft = {"who": "Admin", "when": "daily", "steps": ["Open it.", "Check it.", "Close it."], "record": "note"}
    response = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(draft))])
    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=lambda **k: response)))
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace())
    assert draft_procedure({"text": "Logs shall be kept."}, [], client) == (draft, None)
    monkeypatch.setitem(sys.modules, "anthropic", None)
    assert draft_procedure({"text": "x"}, [])[0] is None


def test_api(compliance):
    frameworks = load_frameworks(FRAMEWORKS)
    client = TestClient(create_app(frameworks=frameworks, index=SearchIndex(frameworks)))
    assert client.get("/api/v1/policies/POL-ACCESS/3").json()["document_id"] == "SOP-ACCESS"
    assert client.get("/api/v1/policies/POL-ACCESS/4").status_code == 422
    assert client.get("/api/v1/policies/POL-X/1").status_code == 404
    assert len(client.get("/api/v1/ai-models").json()) == 7
