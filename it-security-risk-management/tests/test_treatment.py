"""Step 3.9: four strategies, budget and signed decisions."""
import json
import random
from datetime import date, timedelta
from itertools import product

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.compliance import SAMPLES, Compliance
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.live import LiveRisk, cli_evidence
from grc.mapping import Mapper
from grc.policies import PolicyWriter
from grc.registry import Registry
from grc.risk import RiskRegister
from grc.search import SearchIndex
from grc.signoff import PENDING, Decisions
from grc.treatment import STRATEGIES, Treatment

FINDINGS = json.loads((SAMPLES / "red_findings.json").read_text(encoding="utf-8"))
SOON = (date.today() + timedelta(days=90)).isoformat()
SECRET = "only-for-this-test"


@pytest.fixture(scope="module")
def frameworks():
    return load_frameworks(FRAMEWORKS)


def new_live(frameworks, **evidence):
    c = Compliance(Mapper(frameworks), Registry(), **evidence)
    return LiveRisk(c, RiskRegister(list(c.risks.values())))


@pytest.fixture(scope="module")
def treatment(frameworks):
    return Treatment(new_live(frameworks))


@pytest.fixture
def decisions(frameworks, tmp_path):
    live = new_live(frameworks, findings=[], incidents=[])
    d = Decisions(live, PolicyWriter(live.compliance), tmp_path)
    d.signers.register("u-ciso", SECRET)
    return d


# ---- money ----

def test_the_formulas_by_hand(treatment):
    # R-07: API 3M + server 1M, productivity 5 -> half is lost, threat 2 -> 0.25 attempts, weakness 3 -> 10% succeed
    w = treatment.workbench("R-07")
    assert (w["asset_value"], w["sle"], w["aro"], w["ale"]) == (4_000_000, 2_000_000, 0.025, 50_000)
    m = w["strategies"]["mitigate"]
    assert m["options"] == ["S-10"] and m["loss_after_egp"] == 15_000 and m["net_benefit_egp"] == 50_000 - 15_000 - 20_000


def test_every_risk_has_the_four_strategies(treatment):
    for risk_id in treatment.risks:
        w = treatment.workbench(risk_id)
        assert tuple(w["strategies"]) == STRATEGIES and w["strategies"][w["recommended"]]["possible"]
        assert w["strategies"][w["recommended"]]["net_benefit_egp"] >= 0


def test_an_open_finding_makes_the_risk_more_expensive(frameworks):
    live = new_live(frameworks, findings=[], incidents=[])
    before = Treatment(live).losses()["R-02"]
    live.receive_findings(FINDINGS[2])
    assert Treatment(live).losses()["R-02"] > before


def test_a_high_risk_is_never_accepted_silently(treatment):
    data = treatment.data | {"options": [o | {"cost_egp": 10**9} for o in treatment.data["options"]]}
    w = Treatment(treatment.live, data).workbench("R-01")
    assert w["recommended"] == "accept" and "high" in w["warning"]


# ---- budget ----

@pytest.mark.parametrize("budget", [0, 50_000, 100_000, 200_000, 400_000, 10**7])
def test_the_budget_is_never_exceeded_and_nothing_loses_money(treatment, budget):
    r = treatment.optimize(budget)
    assert r["cost_egp"] == sum(o["cost_egp"] for o in r["chosen"]) <= budget
    assert all(o["worth_egp"] >= o["cost_egp"] for o in r["chosen"])
    assert r["net_benefit_egp"] == r["loss_before_egp"] - r["loss_after_egp"] - r["cost_egp"]


def test_the_answer_is_the_best_one(treatment):
    """Compared with a second, separate calculation on random catalogues."""
    dice = random.Random(1)
    for _ in range(5):
        options = [o | {"cost_egp": dice.randint(5, 200) * 1000,
                        "reduces": {r: dice.random() * .8 + .1 for r in dice.sample(list(treatment.risks), 2)}}
                   for o in treatment.data["options"][:8]]
        t, budget = Treatment(treatment.live, treatment.data | {"options": options}), dice.randint(100, 500) * 1000
        losses, best = t.losses(), 0
        for picks in product((0, 1), repeat=8):
            left, cost = dict(losses), 0
            for o, picked in zip(options, picks):
                if picked:
                    cost += o["cost_egp"]
                    left = {r: v * (1 - o["reduces"].get(r, 0)) for r, v in left.items()}
            if cost <= budget:
                best = max(best, sum(losses.values()) - sum(left.values()) - cost)
        assert t.optimize(budget)["net_benefit_egp"] == round(best)


def test_picking_the_best_return_first_is_not_enough(treatment):
    """Why we try all combinations: the small option with the best return blocks the big one."""
    base = treatment.data["options"][0]
    options = [base | {"option_id": "small", "cost_egp": 10_000, "reduces": {"R-01": .1}},
               base | {"option_id": "big", "cost_egp": 100_000, "reduces": {"R-01": .8}}]
    r = Treatment(treatment.live, treatment.data | {"options": options}).optimize(100_000)
    assert [o["option_id"] for o in r["chosen"]] == ["big"]


@pytest.mark.parametrize("change", [{"cost_egp": 0}, {"strategy": "hope"}, {"reduces": {"R-99": .5}}, {"reduces": {"R-01": 2}},
                                    {"control": "CTL-99"}])
def test_bad_options_are_refused(treatment, change):
    first, *others = treatment.data["options"]
    with pytest.raises(ValueError, match="S-01"):
        Treatment(treatment.live, treatment.data | {"options": [first | change, *others]})


# ---- signed decisions ----

def today(decisions, row):
    return next(d["today"] for d in decisions.all() if d["decision_id"] == row["decision_id"])


def test_acceptance_is_locked_until_the_ciso_signs(decisions):
    row = decisions.accept("R-01", "u-owner-shop", "too expensive this year", SOON)
    assert row["state"] == PENDING and today(decisions, row) == "waiting"
    row = decisions.sign(row["decision_id"], "u-ciso", SECRET, True, "agreed until the new shop is ready")
    assert row["state"] == "APPROVED" and today(decisions, row) == "valid"
    with pytest.raises(ValueError, match="not waiting"):
        decisions.sign(row["decision_id"], "u-ciso", SECRET, False, "changed my mind")


def test_who_may_sign(decisions):
    for user in ("u-owner-shop", "u-owner-it"):
        decisions.signers.register(user, SECRET)
    high = decisions.accept("R-01", "u-compliance", "x", SOON)["decision_id"]
    medium = decisions.accept("R-03", "u-compliance", "x", SOON)["decision_id"]
    own = decisions.accept("R-02", "u-owner-shop", "x", SOON)["decision_id"]
    for decision, user in ((high, "u-owner-shop"), (medium, "u-owner-it"), (medium, "u-soc"), (own, "u-owner-shop"), (high, "ai")):
        with pytest.raises(PermissionError, match="may not sign"):
            decisions.sign(decision, user, SECRET, True, "ok")
    assert decisions.sign(medium, "u-owner-shop", SECRET, True, "small loss")["state"] == "APPROVED"
    assert decisions.sign(own, "u-ciso", SECRET, False, "fix it instead")["state"] == "REJECTED"


def test_wrong_passphrase_missing_key_and_empty_reason(decisions):
    d = decisions.accept("R-03", "u-compliance", "x", SOON)["decision_id"]
    with pytest.raises(PermissionError, match="wrong passphrase"):
        decisions.sign(d, "u-ciso", "a wrong one", True, "ok")
    with pytest.raises(PermissionError, match="no key"):
        decisions.sign(d, "u-owner-shop", SECRET, True, "ok")
    with pytest.raises(ValueError, match="rationale"):
        decisions.sign(d, "u-ciso", SECRET, True, "  ")
    assert decisions.all()[0]["state"] == PENDING
    assert SECRET not in decisions.signers.path.read_text(encoding="utf-8")


@pytest.mark.parametrize("user, passphrase", [("u-soc", SECRET), ("nobody", SECRET), ("u-ciso", SECRET), ("u-owner-it", "short")])
def test_keys_only_once_and_only_for_signers(decisions, user, passphrase):
    with pytest.raises(ValueError):
        decisions.signers.register(user, passphrase)


@pytest.mark.parametrize("change", [{"until": "2099-01-01"}, {"rationale": "other"}, {"state": "APPROVED"}, {"signed_by": "u-owner-it"},
                                    {"signature": None}])
def test_an_edited_decision_is_noticed(decisions, change):
    row = decisions.accept("R-01", "u-owner-shop", "x", SOON)
    decisions.sign(row["decision_id"], "u-ciso", SECRET, False, "no")
    [stored] = json.loads(decisions.path.read_text(encoding="utf-8"))
    decisions.path.write_text(json.dumps([stored | change]), encoding="utf-8")
    assert today(decisions, row).startswith("TAMPERED")


def test_an_approval_ends_when_the_risk_rises_or_the_date_passes(decisions, monkeypatch):
    row = decisions.accept("R-01", "u-owner-shop", "x", SOON)
    decisions.sign(row["decision_id"], "u-ciso", SECRET, True, "ok")
    decisions.live.receive_findings(FINDINGS[0])
    assert today(decisions, row).startswith("REVIEW NEEDED")

    class Later(date):
        @classmethod
        def today(cls):
            return date.today() + timedelta(days=91)
    monkeypatch.setattr("grc.signoff.date", Later)
    assert today(decisions, row).startswith("EXPIRED")


def test_a_request_older_than_a_new_finding_cannot_be_approved(decisions):
    row = decisions.accept("R-01", "u-owner-shop", "x", SOON)
    decisions.live.receive_findings(FINDINGS[0])
    with pytest.raises(ValueError, match="ask again"):
        decisions.sign(row["decision_id"], "u-ciso", SECRET, True, "ok")
    assert decisions.sign(row["decision_id"], "u-ciso", SECRET, False, "new attack")["state"] == "REJECTED"


def test_treatment_exception_and_bad_requests(decisions):
    assert decisions.treat("R-01", "mitigate", "u-owner-shop", "S-01 and S-02")["state"] == "DECIDED"
    assert decisions.exception("CTL-03", "AST-LNX-01", "u-owner-it", "old software", SOON)["state"] == PENDING
    with pytest.raises(PermissionError):
        decisions.treat("R-01", "mitigate", "u-owner-it", "not mine")
    far = (date.today() + timedelta(days=400)).isoformat()
    for wrong in (lambda: decisions.treat("R-01", "accept", "u-owner-shop", "x"),
                  lambda: decisions.accept("R-01", "u-owner-shop", "x", far),
                  lambda: decisions.accept("R-01", "u-owner-shop", "x", "2020-01-01"),
                  lambda: decisions.accept("R-01", "u-owner-shop", "x", "soon"),
                  lambda: decisions.accept("R-01", "u-owner-shop", " ", SOON),
                  lambda: decisions.accept("R-01", "stranger", "x", SOON),
                  lambda: decisions.exception("CTL-10", "AST-DC-01", "u-owner-it", "x", SOON),
                  lambda: decisions.exception("CTL-03", "AST-LNX-01", "u-owner-it", "again", SOON)):
        with pytest.raises(ValueError):
            wrong()
    assert len(decisions.all()) == 2


def test_a_policy_is_a_draft_until_it_is_signed_and_again_when_the_text_changes(decisions):
    writer = decisions.writer
    row = decisions.policy("POL-ACCESS", "u-owner-it", "ready")
    assert "DRAFT" in writer.write("POL-ACCESS", 1, decisions.policy_approvals().get("POL-ACCESS"))
    decisions.sign(row["decision_id"], "u-ciso", SECRET, True, "read it")
    for tier in (1, 2, 3):
        text = writer.write("POL-ACCESS", tier, decisions.policy_approvals()["POL-ACCESS"])
        assert "APPROVED by Demo CISO" in text and "DRAFT" not in text
    control = decisions.live.compliance.controls["CTL-01"]
    control["text"] += " It shall be checked."
    assert today(decisions, row) == "REVIEW NEEDED: the text changed" and not decisions.policy_approvals()


def test_api(frameworks, tmp_path):
    api = TestClient(create_app(frameworks=dict(frameworks), index=SearchIndex(frameworks), decisions_folder=tmp_path))
    assert api.get("/api/v1/budget", params={"egp": 200_000}).json()["cost_egp"] <= 200_000
    assert api.get("/api/v1/budget", params={"egp": -1}).status_code == 422
    assert api.get("/api/v1/treatments/R-01").json()["recommended"] == "mitigate"
    assert api.get("/api/v1/treatments/R-99").status_code == 404
    ask = {"kind": "policy", "target": "POL-ACCESS", "by": "u-owner-it", "reason": "ready"}
    d = api.post("/api/v1/decisions", json=ask).json()["decision_id"]
    assert api.post("/api/v1/decisions", json=ask | {"kind": "accept", "target": "R-01"}).status_code == 422  # no end date
    assert api.post("/api/v1/decisions", json=ask | {"kind": "treat", "target": "R-01", "strategy": "avoid"}).status_code == 403
    signature = {"by": "u-ciso", "passphrase": SECRET, "approve": True, "rationale": "read it"}
    refused = api.post(f"/api/v1/decisions/{d}/signature", json=signature)
    assert refused.status_code == 403 and SECRET not in refused.text
    assert api.get("/api/v1/policies/POL-ACCESS/1").json()["status"] == "draft"
    from grc.signoff import Signers
    Signers(Registry().people, tmp_path).register("u-ciso", SECRET)
    assert api.post(f"/api/v1/decisions/{d}/signature", json=signature).status_code == 200
    assert api.get("/api/v1/policies/POL-ACCESS/1").json()["status"] == "approved"
    assert api.get("/api/v1/decisions").json()[0]["today"] == "valid"


def test_the_command_line_uses_the_samples_only_until_the_server_received_something(tmp_path, monkeypatch):
    assert cli_evidence(tmp_path / "live.json")[0] == {}
    monkeypatch.setattr("grc.live.ROOT", tmp_path)
    (tmp_path / "live.json").write_text(json.dumps({"findings": FINDINGS[:1], "incidents": []}), encoding="utf-8")
    assert cli_evidence(tmp_path / "live.json")[0] == {"findings": FINDINGS[:1], "incidents": []}
