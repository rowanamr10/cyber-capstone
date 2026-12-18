import json

import pytest

from agent.state import StateStore


@pytest.fixture
def store(tmp_path):
    s = StateStore("run-1", tmp_path / "state.db")
    yield s
    s.close()


def test_endpoints_are_not_duplicated(store):
    store.add_endpoint("GET", "http://127.0.0.1:3000/rest/products/search", ["q"])
    store.add_endpoint("get", "http://127.0.0.1:3000/rest/products/search", ["q"])
    assert len(store.endpoints()) == 1
    assert store.endpoints()[0]["params"] == ["q"]


def test_credentials_saved_and_updated(store):
    store.save_credential("user_a", "jwt", "old-token")
    store.save_credential("user_a", "jwt", "new-token")
    assert store.get_credential("user_a", "jwt") == "new-token"
    assert store.get_credential("user_b", "jwt") is None


def test_same_payload_is_never_tried_twice(store):
    ep = "http://127.0.0.1:3000/rest/user/login"
    assert not store.already_tried(ep, "email", "' OR 1=1--")
    assert store.record_attempt("web", ep, "email", "' OR 1=1--", "failed", 401)
    assert store.already_tried(ep, "email", "' OR 1=1--")
    assert store.record_attempt("web", ep, "email", "' OR 1=1--", "failed", 401) is False
    # a different parameter is a different attempt
    assert not store.already_tried(ep, "password", "' OR 1=1--")


def test_bad_outcome_rejected(store):
    with pytest.raises(ValueError):
        store.record_attempt("web", "u", "p", "x", "maybe")


def test_chain_steps_are_ordered(store):
    assert store.add_chain_link("SQLi login bypass", "CWE-89", "boolean diff", "jwt for user_a") == 1
    assert store.add_chain_link("IDOR on basket", "CWE-639", "two-account compare") == 2
    assert [c["step"] for c in store.chain()] == [1, 2]


def test_llm_summary_hides_secrets_and_stays_small(store):
    store.save_credential("user_a", "jwt", "eyJSECRETVALUE")
    for i in range(50):
        store.record_attempt("web", "http://127.0.0.1:3000/x", "q", f"payload-{i}" + "A" * 500, "failed", 400)
    summary = store.summary_for_llm()
    text = json.dumps(summary)
    assert "eyJSECRETVALUE" not in text
    assert "user_a:jwt" in summary["credentials_available"]
    assert len(summary["recent_failures"]) == 10
    assert all(len(f["payload"]) <= 80 for f in summary["recent_failures"])
    assert summary["attempt_counts"] == {"failed": 50}


def test_runs_are_kept_apart(tmp_path):
    db = tmp_path / "state.db"
    a, b = StateStore("run-a", db), StateStore("run-b", db)
    a.add_endpoint("GET", "http://127.0.0.1:3000/a")
    assert b.endpoints() == []
