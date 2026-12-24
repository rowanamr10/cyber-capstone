"""The live Red-evasion vs Blue-adaptation round (SRS E01-01, E02-01, and the honesty rule M04-03)."""
import pytest

from loop.evade import adapt, login_ladder
from loop.gateway import Gateway
from loop.round import RepairedLogin, Round
from loop.scenario import start_grc, stop_grc
from loop.shop import Shop
from pipeline import waf


@pytest.fixture(scope="module")
def played(tmp_path_factory):
    folder = tmp_path_factory.mktemp("round")
    (folder / "grc").mkdir()
    server, url = start_grc(folder / "grc")
    result = Round(folder, url, show=lambda text: None).run()
    result["folder"] = folder
    yield result
    stop_grc(server)


def test_red_needs_a_technique_change_to_get_through(played):
    assert played["winner"] == "' OR 'x'='x'--"  # not the digit form the patch knows
    assert waf.check("' OR 1=1--") == "VP-SQLI-01"          # the known form is caught
    assert waf.check(played["winner"]) == "VP-SQLI-02"      # the variant needs a second signature


def test_the_journal_shows_the_whole_adaptation(played):
    tries = [r["what"] for r in played["steps"] if r["what"].startswith("login via")]
    assert tries[:3] == ["login via the original payload: blocked",
                         "login via URL-encoded: blocked",
                         "login via a string comparison instead of 1=1: verified"]


def test_blue_learns_the_signature_live(played):
    assert played["learned"] == "VP-SQLI-02"
    learned = next(r for r in played["steps"] if "learned and switched on" in r["what"])
    blocked = next(r for r in played["steps"] if "the same variant again" in r["what"])
    assert learned["utc"] < blocked["utc"]          # it learned before it blocked
    assert "HTTP 403" in blocked["what"]


def test_the_residual_risk_moves_during_the_round(played):
    before, bypass, after = played["risks"].values()
    assert before["R-01"] < bypass["R-01"]          # proving the bypass raises the risk
    assert after["R-01"] == before["R-01"]          # the learned patch brings it back


def test_an_unverifiable_exploit_is_refused(played):
    refused = next(r for r in played["steps"] if "nothing is reported" in r["what"])
    assert "no session token" in refused["what"]
    assert not any("against a repaired" in r.get("what", "") and r.get("basis") == "api" for r in played["steps"])


def test_adapt_never_reports_an_accepted_but_unproven_hit():
    from agent.verifier import VerifyResult

    class R:
        def __init__(self, code): self.status_code, self.text, self.headers = code, "", {}

    seen = []
    # every variant is accepted (200) but none is really proven
    step, result = adapt(lambda p: R(200), login_ladder(),
                         lambda p, r: VerifyResult(False, "boolean_diff", "no token"),
                         record=seen.append)
    assert step is None and not result.verified
    assert [s["result"] for s in seen] == ["accepted but not proven"] * 3


def test_a_repaired_login_answers_200_but_gives_no_session(tmp_path):
    gateway = Gateway(RepairedLogin(), tmp_path / "g.jsonl")
    try:
        import httpx
        answer = httpx.post(gateway.url + "/rest/user/login", json={"email": "' OR 'x'='x'--", "password": "x"}, trust_env=False)
        assert answer.status_code == 200 and answer.json()["authentication"] is None
    finally:
        gateway.close()
