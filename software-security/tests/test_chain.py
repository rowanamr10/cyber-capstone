from agent.chain import ChainPlanner, ChainStep, chain_to_finding
from agent.state import StateStore
from agent.verifier import VerifyResult


def ok(evidence, unlocked=None):
    return lambda ctx, cc: (VerifyResult(True, "m", evidence), unlocked)


def fail(evidence):
    return lambda ctx, cc: (VerifyResult(False, "m", evidence), None)


def test_two_step_chain_completes_and_unlocks(tmp_path):
    state = StateStore("run-c", tmp_path / "s.db")
    steps = [
        ChainStep("SQLi login bypass", "CWE-89", requires=None, provides="session",
                  prove=ok("boolean diff proved SQLi", unlocked="jwt-xyz")),
        ChainStep("IDOR with session", "CWE-639", requires="session", provides=None,
                  prove=ok("read another user's basket")),
    ]
    result = ChainPlanner(steps).run(None, state)
    assert result.completed and result.length == 2
    assert [s["step"] for s in result.verified_steps] == [1, 2]
    assert state.chain()[0]["unlocks"] == "session"


def test_chain_stops_when_a_step_is_unverified(tmp_path):
    state = StateStore("run-c2", tmp_path / "s.db")
    steps = [
        ChainStep("SQLi login bypass", "CWE-89", None, "session", ok("ok", "jwt")),
        ChainStep("IDOR", "CWE-639", "session", None, fail("access denied")),
    ]
    result = ChainPlanner(steps).run(None, state)
    assert not result.completed
    assert result.stopped_at == "IDOR"
    assert result.length == 1          # only the first step counts


def test_chain_stops_when_precondition_missing():
    steps = [
        ChainStep("step needs session", "CWE-639", requires="session", provides=None,
                  prove=ok("should not run")),
    ]
    result = ChainPlanner(steps).run(None)
    assert not result.completed and result.length == 0


def test_chain_to_finding_needs_two_steps():
    one = [ChainStep("only step", "CWE-89", None, None, ok("x"))]
    r1 = ChainPlanner(one).run(None)
    assert chain_to_finding(r1, "AST-WEB-01", "single") is None

    two = [ChainStep("a", "CWE-89", None, "s", ok("x", "v")),
           ChainStep("b", "CWE-639", "s", None, ok("y"))]
    r2 = ChainPlanner(two).run(None)
    f = chain_to_finding(r2, "AST-WEB-01", "Account takeover chain")
    assert f is not None
    assert len(f.chain_steps) == 2
    assert f.verification.method == "attack_chain"
