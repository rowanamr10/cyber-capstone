"""Step 3.10: recovery plans, sites, supplier contracts, breach clock and after-action reviews."""
import copy
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.compliance import SAMPLES
from grc.continuity import Continuity, InvalidPlan, check_plan, load_continuity
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.mapping import Mapper
from grc.registry import Registry
from grc.search import SearchIndex
from grc.sla import audit_sla
from grc.threat_model import ThreatModel
from grc.workspace import build

ASSET = {"mtd_minutes": 240, "rpo_minutes": 15}
WEAK, GOOD = ((SAMPLES / f"sla_{n}.pdf").read_bytes() for n in ("weak", "good"))
THURSDAY = datetime(2026, 12, 24, 8, 0, tzinfo=timezone.utc)
SECRET = "only-for-this-test"


@pytest.fixture(scope="module")
def frameworks():
    return load_frameworks(FRAMEWORKS)


@pytest.fixture
def w(frameworks, tmp_path):
    return build(Mapper(frameworks), Registry(), folder=tmp_path)


@pytest.fixture(scope="module")
def continuity():
    return Continuity(ThreatModel(Registry()))


# ---- business impact analysis ----

def test_the_two_rules_are_separate():
    assert check_plan(ASSET, 180, 60, 15) | {"downtime": 240, "spare": 0, "rpo_met": True} == check_plan(ASSET, 180, 60, 15)
    late_copy = check_plan(ASSET, 10, 10, 9999)  # a bad RPO never touches the first rule
    assert late_copy["spare"] == 220 and not late_copy["rpo_met"]
    with pytest.raises(InvalidPlan, match="1 minutes too long"):
        check_plan(ASSET, 181, 60, 0)  # and a perfect RPO does not save a plan that is too slow


@pytest.mark.parametrize("numbers", [(-1, 5, 5), (0, 5, 5), (5, -5, 5), (5, 5, -1), (5.5, 5, 5), ("5", 5, 5), (None, 5, 5), (True, 5, 5)])
def test_bad_numbers_are_refused(numbers):
    with pytest.raises(InvalidPlan):
        check_plan(ASSET, *numbers)


def test_our_own_file_cannot_hold_an_impossible_plan():
    data = load_continuity()
    data["plans"]["AST-DC-01"]["wrt"] = 90
    with pytest.raises(ValueError, match="AST-DC-01: RTO 60"):
        Continuity(ThreatModel(Registry()), data)
    del data["plans"]["AST-DC-01"]
    with pytest.raises(ValueError, match="AST-DC-01: no recovery plan"):
        Continuity(ThreatModel(Registry()), data)


def test_plans_are_compared_with_what_they_need(continuity):
    rows = {r["asset_id"]: r for r in continuity.analysis()}
    assert rows["AST-WEB-01"]["waits_for"] == {"AST-API-01": 180, "AST-LNX-01": 240} and not rows["AST-WEB-01"]["possible"]
    assert rows["AST-FW-01"]["possible"] and not rows["AST-FW-01"]["rpo_met"]


# ---- sites ----

def test_a_system_must_be_ready_for_those_that_need_it(continuity):
    assert continuity.latest_start("AST-LNX-01") == (180, "AST-WEB-01")  # alone it would have 600 minutes
    sites = {r["asset_id"]: r["site"]["site"] for r in continuity.recommend_sites()["systems"]}
    assert sites == {"AST-WEB-01": "hot", "AST-API-01": "hot", "AST-LNX-01": "hot", "AST-DC-01": "hot", "AST-FW-01": "mirrored",
                     "AST-BOT-01": "warm"}


@pytest.mark.parametrize("budget", [0, 300_000, 500_000, 800_000, 10**7])
def test_budget(continuity, budget):
    r = continuity.recommend_sites(budget)
    covered = {x["asset_id"] for x in r["systems"] if x["covered"]}
    assert r["cost_egp"] <= budget
    assert all(set(continuity.threats.needs(a)) <= covered for a in covered)
    assert len(covered) == 6 or budget < r["cost_for_all_egp"]


def test_no_site_is_said_openly_and_slow_systems_get_a_cheap_one():
    data = load_continuity()
    registry = Registry()
    alone = copy.deepcopy(registry.assets)
    for a in alone.values():
        a |= {"depends_on": [], "mtd_minutes": 10_000, "rpo_minutes": 2000}
    alone["AST-FW-01"]["mtd_minutes"] = 46  # needs 31 minutes at most
    registry.assets = alone
    data["sites"] = [s for s in data["sites"] if s["site"] != "mirrored"]
    sites = {r["asset_id"]: r["site"] for r in Continuity(ThreatModel(registry), data).recommend_sites()["systems"]}
    assert sites["AST-FW-01"] is None and sites["AST-LNX-01"]["site"] == "shared"


# ---- contracts ----

def test_weak_and_good_contract():
    asset = Registry().assets["AST-WEB-01"]
    weak, good = audit_sla(WEAK, asset), audit_sla(GOOD, asset)
    assert {f["problem"] for f in weak["flags"]} == {"effort", "no number", "only a wish", "escape word", "supplier decides",
                                                     "one side changes it", "you must ask", "only a credit"}
    assert {m["subject"] for m in weak["missing"]} == {"restore time", "breach notice", "data return", "audit"}
    assert good["flags"] == [] and good["missing"] == [] and good["uptime"][0]["allowed_downtime_minutes"] == 22


def test_uptime_is_compared_with_the_mtd():
    text = b"The supplier shall keep an availability of 99% in every month."
    assert audit_sla(text, ASSET)["uptime"] == [{"page": 1, "percent": 99.0, "period": "month", "allowed_downtime_minutes": 438, "fits_mtd": False}]
    assert audit_sla(b"The supplier guarantees an uptime of 99.9%.", ASSET)["flags"][0]["problem"] == "no period"


@pytest.mark.parametrize("data", [b"", b"\xff\xfe\x00", b"%PDF-broken"])
def test_unreadable_contracts(data):
    with pytest.raises(ValueError):
        audit_sla(data)


# ---- breach clock ----

def clock(w, breach, now):
    return {n["clause"]: n for n in w.breaches.clock(breach, now)}


def test_seventy_two_hours_and_three_working_days(w):
    b = w.breaches.open("AST-WEB-01", "data was read", "u-compliance", "2026-12-24T08:00:00Z", 100, now=THURSDAY)
    c = clock(w, b, THURSDAY + timedelta(hours=71))
    for clause in ("GDPR:Art. 33(1)", "PDPL:Art. 7(1)"):
        assert (c[clause]["deadline_utc"], c[clause]["status"], c[clause]["left"]) == ("2026-12-27T08:00:00Z", "RUNNING", "1 h 0 min")
    assert c["GDPR:Art. 34(1)"]["status"] == "NOW" and c["PDPL:Art. 7(2)"]["status"] == "WAITING"
    assert clock(w, b, THURSDAY + timedelta(hours=73))["PDPL:Art. 7(1)"]["status"] == "OVERDUE"

    b = w.breaches.mark_sent(b["breach_id"], "PDPL:Art. 7(1)", "u-compliance", "2026-12-24T10:00:00Z", THURSDAY + timedelta(hours=3))
    c = clock(w, b, THURSDAY + timedelta(hours=3))
    assert c["PDPL:Art. 7(1)"]["status"] == "SENT"
    assert c["PDPL:Art. 7(2)"]["deadline_utc"] == "2026-12-29T10:00:00Z"  # Friday and Saturday do not count
    b = w.breaches.mark_sent(b["breach_id"], "GDPR:Art. 33(1)", "u-ciso", now=THURSDAY + timedelta(hours=80))
    assert clock(w, b, THURSDAY + timedelta(hours=90))["GDPR:Art. 33(1)"]["status"] == "SENT LATE"


def test_low_risk_and_a_system_without_a_marked_law(w):
    low = w.breaches.open("AST-WEB-01", "x", "u-compliance", high_risk=False)
    assert "GDPR:Art. 34(1)" not in clock(w, low, datetime.now(timezone.utc))
    api = w.breaches.open("AST-API-01", "x", "u-compliance")  # personal data, but no privacy law in the registry
    assert api["law_to_check"] and api["laws"] == ["GDPR", "PDPL"] and "lawyer" in w.breaches.draft(api)


def test_wrong_breach_records(w):
    now = {"now": THURSDAY}
    b = w.breaches.open("AST-WEB-01", "x", "u-compliance", **now)["breach_id"]
    for wrong in (lambda: w.breaches.open("AST-FW-01", "x", "u-compliance", **now),  # no personal data
                  lambda: w.breaches.open("AST-WEB-01", " ", "u-compliance", **now),
                  lambda: w.breaches.open("AST-WEB-01", "x", "stranger", **now),
                  lambda: w.breaches.open("AST-WEB-01", "x", "u-compliance", "2027-01-01T00:00:00Z", **now),
                  lambda: w.breaches.open("AST-WEB-01", "x", "u-compliance", "yesterday", **now),
                  lambda: w.breaches.mark_sent(b, "GDPR:Art. 5", "u-ciso", **now),
                  lambda: w.breaches.mark_sent(b, "GDPR:Art. 33(1)", "u-ciso", "2020-01-01T00:00:00Z", **now)):
        with pytest.raises(ValueError):
            wrong()
    with pytest.raises(PermissionError):
        w.breaches.mark_sent(b, "GDPR:Art. 33(1)", "u-soc", **now)


def test_the_draft_invents_nothing_and_the_right_people_are_called(w):
    b = w.breaches.open("AST-WEB-01", "Baskets were read", "u-compliance", "2026-12-24T08:00:00Z", now=THURSDAY)
    text = w.breaches.draft(b, THURSDAY)
    assert "DRAFT" in text and "Baskets were read" in text and "People affected: [fill in" in text and "2026-12-27T08:00:00Z" in text
    calls = {c["role"]: c["call_before_utc"] for c in w.breaches.call_list("AST-BOT-01", THURSDAY, serious=True)}
    assert len(calls) == 5 and calls["Crisis manager"] == "2026-12-24T08:30:00Z"
    assert len(w.breaches.call_list("AST-BOT-01", THURSDAY)) == 2


# ---- after-action reviews ----

def incident(w, asset_id):
    return next(i for i in w.live.incidents if i["target_asset"] == asset_id)


def test_times_against_targets(w):
    base = incident(w, "AST-DC-01")
    assert [t["result"] for t in w.reviews.times(base)] == ["met"] * 3 and w.reviews.recommendations(base) == []
    slow = base | {"mttd_sec": 301, "mttc_sec": 900, "residual_status": "contained"}
    assert [t["result"] for t in w.reviews.times(slow)] == ["MISSED", "met", "still running"]
    assert "detected within 300 seconds" in w.reviews.recommendations(slow)[0]["change"]
    waiting = base | {"mttc_sec": 5000, "residual_status": "pending_approval"}
    assert w.reviews.times(waiting)[1] | {"result": "MISSED", "finished": False} == w.reviews.times(waiting)[1]


def test_a_review_of_an_attack_and_of_a_missed_one(w):
    attack = w.reviews.review(incident(w, "AST-LNX-01")["incident_id"][:8])
    assert [t["utc"] for t in attack["timeline"]] == ["2026-12-20T10:30:00Z", "2026-12-20T10:30:58Z", "2026-12-20T10:30:58Z"]
    assert attack["risks"][0]["risk_id"] == "R-05" and attack["times"]
    missed = w.reviews.review(incident(w, "AST-API-01")["incident_id"])
    assert missed["times"] is None and missed["red_finding"]
    assert [r["control_id"] for r in missed["recommendations"]] == ["CTL-05", "CTL-01"]
    chatbot = w.reviews.review(incident(w, "AST-BOT-01")["incident_id"])
    assert "Monitoring shall also cover AST-BOT-01" in chatbot["recommendations"][0]["change"]
    for bad in ("", "a4d7", "ffffffff"):
        with pytest.raises(ValueError):
            w.reviews.find(bad)


def test_a_signed_review_changes_the_standard_and_its_approval(w):
    w.decisions.signers.register("u-ciso", SECRET)

    def sign(row):
        return w.decisions.sign(row["decision_id"], "u-ciso", SECRET, True, "read it")
    sign(w.decisions.policy("POL-ACCESS", "u-owner-it", "ready"))
    assert "POL-ACCESS" in w.decisions.policy_approvals()
    row = sign(w.decisions.review(incident(w, "AST-API-01")["incident_id"][:8], "u-soc", "complete"))
    assert "POL-ACCESS" not in w.decisions.policy_approvals()  # CTL-01 learned something: read it again
    assert "learned from incidents" in w.writer.write("POL-ACCESS", 2) and "CWE-639 on AST-API-01" in w.writer.write("POL-ACCESS", 2)
    sign(w.decisions.policy("POL-ACCESS", "u-owner-it", "with the lesson"))
    assert "POL-ACCESS" in w.decisions.policy_approvals()
    assert "SIGNED by u-ciso" in w.reviews.markdown(row["target"], w.decisions.review_approvals()[row["target"]])
    w.live.receive_incident(incident(w, "AST-API-01") | {"residual_status": "mitigated"})
    assert not w.decisions.review_approvals()  # the record changed after the signature


def test_api(frameworks, tmp_path):
    api = TestClient(create_app(frameworks=dict(frameworks), index=SearchIndex(frameworks), decisions_folder=tmp_path))
    assert len(api.get("/api/v1/recovery").json()) == 6
    plan = {"asset_id": "AST-WEB-01", "rto": 100, "wrt": 60, "data_copy": 15}
    assert api.post("/api/v1/recovery/check", json=plan).json()["spare"] == 80
    for bad in ({"rto": 181}, {"rto": -5}, {"rto": "100"}, {"asset_id": "AST-NONE"}):
        assert api.post("/api/v1/recovery/check", json=plan | bad).status_code == 422
    assert api.get("/api/v1/recovery/sites", params={"budget": 0}).json()["cost_egp"] == 0
    sla = api.post("/api/v1/sla", files={"file": ("sla.pdf", WEAK)}, data={"asset_id": "AST-WEB-01"})
    assert sla.json()["uptime"][0]["fits_mtd"] is True
    assert api.post("/api/v1/sla", files={"file": ("x.bin", b"\xff\xfe\x00")}).status_code == 422
    breach = api.post("/api/v1/breaches", json={"asset_id": "AST-WEB-01", "what": "x", "by": "u-compliance"})
    assert breach.status_code == 201 and len(breach.json()["clock"]) == 4
    url = f"/api/v1/breaches/{breach.json()['breach_id']}/sent"
    assert api.post(url, json={"clause": "GDPR:Art. 33(1)", "by": "u-soc"}).status_code == 403
    assert api.post(url, json={"clause": "GDPR:Art. 33(1)", "by": "u-compliance"}).status_code == 200
    assert "SENT" in {n["status"] for n in api.get("/api/v1/breaches").json()[0]["clock"]}
    assert api.get("/api/v1/incidents/64156c28/review").json()["signed"] is False
    assert api.get("/api/v1/incidents/nothing/review").status_code == 422
