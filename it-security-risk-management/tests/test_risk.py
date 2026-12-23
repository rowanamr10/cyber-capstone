"""Step 3.7: risk methods, single points of failure and STRIDE."""
import copy
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.compliance import Compliance
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.mapping import Mapper
from grc.registry import ROOT, Registry
from grc.risk import AREAS, FIVE, LEVELS, RiskRegister, load_methods
from grc.threat_model import STRIDE, ThreatModel


def risk(threat, weakness, **impact):
    return {"risk_id": "R", "title": "t", "owner": "o", "threat": threat, "weakness": weakness,
            "impact": dict.fromkeys(AREAS, 1) | impact}


def score(method, *args, **impact):
    return RiskRegister([risk(*args, **impact)]).score("R", method)


@pytest.fixture(scope="module")
def compliance():
    return Compliance(Mapper(load_frameworks(FRAMEWORKS)), Registry())


@pytest.fixture(scope="module")
def register(compliance):
    return RiskRegister(list(compliance.risks.values()))


@pytest.fixture(scope="module")
def model(compliance):
    return ThreatModel(compliance.registry, compliance.findings, compliance.incidents)


# ---- worked out by hand ----

@pytest.mark.parametrize("method, result, level", [
    ("NIST", "high", "high"),       # likelihood high x impact high
    ("ISO27005", 6, "high"),        # 3 + 2 + 1
    ("OCTAVE", 2, "medium"),        # 4x1 + 5x3 + 3x1 + 1x1 + 2x1 = 25, probability high
    ("CRAMM", 6, "high"),           # asset 8, threat 4, vulnerability 2
    ("MEHARI", 4, "high"),
    ("EBIOS", 3, "high"),
    ("CUSTOM", 22, "low"),          # likelihood 3.5, mean impact 1.6
])
def test_scores_by_hand(method, result, level):
    s = score(method, 4, 3, financial=4)
    assert (s["result"], s["level"]) == (result, level)


@pytest.mark.parametrize("method", load_methods())
def test_every_input_has_a_level_and_a_worse_input_never_scores_better(method):
    def severity(t, w, i):
        s = score(method, t, w, **dict.fromkeys(AREAS, i))
        return LEVELS.index(s["level"])
    grid = {(t, w, i): severity(t, w, i) for t in range(1, 6) for w in range(1, 6) for i in range(1, 6)}
    for (t, w, i), value in grid.items():
        for worse in ((t + 1, w, i), (t, w + 1, i), (t, w, i + 1)):
            assert grid.get(worse, 2) >= value, (method, (t, w, i), worse)
    assert grid[1, 1, 1] == 0 and grid[5, 5, 5] == 2


def test_the_analyst_can_change_weights_and_tables(register):
    money = risk(4, 4, financial=5)
    plain = RiskRegister([money])
    assert plain.with_weights({"financial": 10}).score("R", "CUSTOM")["result"] > plain.score("R", "CUSTOM")["result"]
    methods = copy.deepcopy(load_methods())
    methods["NIST"]["matrix"][3][4] = "medium"
    assert plain.score("R", "NIST")["level"] == "high"
    assert RiskRegister([money], methods).score("R", "NIST")["level"] == "medium"


@pytest.mark.parametrize("weights", [{"luck": 1}, {"threat": -1}, {"threat": 0, "weakness": 0}, dict.fromkeys(AREAS, 0)])
def test_bad_weights_are_refused(register, weights):
    with pytest.raises(ValueError):
        register.with_weights(weights)


@pytest.mark.parametrize("field, value", [("threat", 6), ("weakness", 0), ("threat", None), ("threat", True), ("impact", {})])
def test_bad_estimates_are_refused(field, value):
    with pytest.raises(ValueError, match="from 1 to 5"):
        RiskRegister([risk(3, 3) | {field: value}])


def test_the_register_is_sorted_and_explained(register):
    for method in register.methods:
        rows = register.assess(method)
        assert len(rows) == 8 and all(len(r["steps"]) >= 3 for r in rows)
        order = [LEVELS.index(r["level"]) for r in rows]
        assert order == sorted(order, reverse=True)
    assert [FIVE.index(r["result"]) for r in register.assess("NIST")][0] == 4
    assert register.assess("OCTAVE")[0]["result"] == 1


# ---- dependencies ----

def assets(**depends_on):
    return SimpleNamespace(assets={a: {"name": a, "type": "firewall", "value_egp": 10, "mtd_minutes": 60, "depends_on": d}
                                   for a, d in depends_on.items()})


def test_a_failure_spreads_through_other_assets():
    m = ThreatModel(assets(A=["B"], B=["C"], C=[], D=[]))
    assert m.stops("C") == ["A", "B"] and m.needs("A") == ["B", "C"]
    assert [r["asset_id"] for r in m.single_points_of_failure()] == ["C", "B"]
    assert m.single_points_of_failure()[0]["value_egp"] == 30


def test_a_second_instance_and_a_circle():
    r = assets(A=["B"], B=[])
    r.assets["B"]["instances"] = 2
    assert ThreatModel(r).single_points_of_failure() == []
    assert ThreatModel(assets(A=["B"], B=["A"])).needs("A") == ["B"]


def test_the_firewall_is_the_worst_single_point_of_failure(model):
    rows = model.single_points_of_failure()
    assert rows[0]["asset_id"] == "AST-FW-01" and len(rows[0]["stops"]) == 5
    assert ("AST-WEB-01", "AST-LNX-01") in {(r["asset_id"], r["needs"]) for r in model.slower_than_needed()}


# ---- STRIDE ----

def test_every_asset_has_all_six_categories_and_real_controls(model, compliance):
    for a in model.assets:
        rows = model.stride(a)
        assert {t["stride"] for t in rows} == set(STRIDE)
        for t in rows:
            for c in t["controls"]:
                on = compliance.controls[c]["assets"]
                assert on == "all" or a in on, (t["threat_id"], c)


def test_red_and_blue_evidence(model):
    status = {(t["asset_id"], t["stride"]): t["status"] for a in model.assets for t in model.stride(a)}
    assert status["AST-WEB-01", "Elevation of Privilege"] == "proven by the Red Team"
    assert status["AST-BOT-01", "Tampering"] == "proven by the Red Team"
    assert status["AST-DC-01", "Information Disclosure"] == "seen by the Blue Team"
    assert status["AST-BOT-01", "Repudiation"] == "no control planned"
    assert status["AST-DC-01", "Spoofing"] == "not tested yet"


def test_the_model_admits_what_it_missed(model):
    missed = model.not_predicted()
    assert [f["verified_poc"]["verification_method"] for f in missed] == ["attack_chain"]


def test_bad_threat_data_is_refused(compliance):
    threats = json.loads((ROOT / "data" / "threats.json").read_text(encoding="utf-8"))["threats"]
    with pytest.raises(ValueError, match="unknown STRIDE"):
        ThreatModel(compliance.registry, threats=[threats[0] | {"stride": "Magic"}, *threats])
    with pytest.raises(ValueError, match="no threats"):
        ThreatModel(compliance.registry, threats=threats[:6])


def test_api(tmp_path):
    client = TestClient(create_app(reviews_file=tmp_path / "r.json", uploads=tmp_path))
    assert client.get("/api/v1/risks", params={"method": "OCTAVE"}).json()[0]["risk_id"] == "R-01"
    assert client.get("/api/v1/risks", params={"method": "GUESS"}).status_code == 404
    assert client.get("/api/v1/dependencies").json()["single_points_of_failure"][0]["asset_id"] == "AST-FW-01"
    assert len(client.get("/api/v1/threats/AST-API-01").json()) == 6
    assert client.get("/api/v1/threats/AST-NONE").status_code == 404
