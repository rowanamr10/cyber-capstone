import json

import httpx
import pytest

from agent.execution import (
    BudgetExceededError,
    OutOfScopeError,
    ScopedClient,
    check_scope,
)


# ---- allowlist ----------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:3000/",
    "http://localhost:3000/rest/products",
    "http://172.20.0.10:3000/",
    "https://172.20.0.254/",
])
def test_lab_targets_allowed(url):
    check_scope(url)  # must not raise


@pytest.mark.parametrize("url", [
    "http://8.8.8.8/",                 # public internet
    "http://10.0.0.5/",                # another private network (e.g. university)
    "http://172.20.1.10/",             # next to the lab subnet, but outside it
    "http://example.com/",             # hostnames are never resolved
    "http://localhost.evil.com/",      # trick hostname
    "http://127.0.0.1@8.8.8.8/",       # user@host trick: real host is 8.8.8.8
    "ftp://127.0.0.1/",                # wrong scheme
    "file:///etc/passwd",
])
def test_outside_targets_blocked(url):
    with pytest.raises(OutOfScopeError):
        check_scope(url)


# ---- client behaviour ---------------------------------------------------

def make_client(tmp_path, handler, **kw):
    return ScopedClient(
        exercise_run_id="3f6c1a2e-8b4d-4c1e-9a7f-2d5e6b8c9a01",
        min_interval_sec=0,
        audit_log=tmp_path / "audit.jsonl",
        transport=httpx.MockTransport(handler),
        **kw,
    )


def test_headers_added(tmp_path):
    seen = {}

    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200)

    c = make_client(tmp_path, handler)
    c.get("http://127.0.0.1:3000/", stage=2)
    assert seen["x-exercise-run-id"] == "3f6c1a2e-8b4d-4c1e-9a7f-2d5e6b8c9a01"
    assert seen["x-attack-stage"] == "2"


def test_blocked_request_never_reaches_network(tmp_path):
    calls = []
    c = make_client(tmp_path, lambda r: calls.append(r) or httpx.Response(200))
    with pytest.raises(OutOfScopeError):
        c.get("http://8.8.8.8/")
    assert calls == []
    log = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert log[-1]["status"] == "BLOCKED"


def test_redirect_outside_lab_not_followed(tmp_path):
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://8.8.8.8/"})

    c = make_client(tmp_path, handler)
    r = c.get("http://127.0.0.1:3000/redirect")
    assert r.status_code == 302
    assert calls == ["http://127.0.0.1:3000/redirect"]


def test_budget_enforced(tmp_path):
    c = make_client(tmp_path, lambda r: httpx.Response(200), max_requests=3)
    for _ in range(3):
        c.get("http://127.0.0.1:3000/")
    with pytest.raises(BudgetExceededError):
        c.get("http://127.0.0.1:3000/")
