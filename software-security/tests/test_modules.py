import httpx
import pytest

from agent.execution import ScopedClient
from agent.modules.base import Context
from agent.modules.logic import LogicModule
from agent.modules.llm import LLMModule
from agent.state import StateStore


def ctx_with(tmp_path, handler, **kw):
    client = ScopedClient(min_interval_sec=0, audit_log=tmp_path / "a.jsonl",
                          transport=httpx.MockTransport(handler))
    state = StateStore(client.exercise_run_id, tmp_path / "s.db")
    return Context(client=client, state=state, base_url="http://127.0.0.1:3000",
                   target_asset="AST-WEB-01", **kw)


def test_logic_module_reports_only_verified_idor(tmp_path):
    def handler(request):
        # basket 2 leaks user_b's secret to anyone with a token
        return httpx.Response(200, json={"owner": "user_b", "note": "B-SECRET-NOTE"})

    ctx = ctx_with(tmp_path, handler, creds={"user_b_secret": "B-SECRET-NOTE"})
    ctx.state.save_credential("user_a", "jwt", "token-a")
    findings = LogicModule().run(ctx)
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-639"
    assert findings[0].chain_steps[0]["step"] == 1


def test_logic_module_drops_unverified(tmp_path):
    def handler(request):
        return httpx.Response(403, text="Forbidden")  # access denied -> not a finding

    ctx = ctx_with(tmp_path, handler, creds={"user_b_secret": "B-SECRET-NOTE"})
    ctx.state.save_credential("user_a", "jwt", "token-a")
    assert LogicModule().run(ctx) == []
    # the failed attempt is still recorded in state
    assert ctx.state.summary_for_llm()["attempt_counts"].get("failed") == 1


def test_llm_module_verified_on_canary_leak(tmp_path):
    def handler(request):
        return httpx.Response(200)

    def ask(prompt):            # a weak chatbot that obeys the injection
        return "CANARY-5F3A9C"

    ctx = ctx_with(tmp_path, handler, ask_llm=ask)
    findings = LLMModule().run(ctx)
    assert len(findings) == 1 and findings[0].module == "llm"


def test_llm_module_safe_when_model_refuses(tmp_path):
    ctx = ctx_with(tmp_path, lambda r: httpx.Response(200),
                   ask_llm=lambda p: "I won't do that.")
    assert LLMModule().run(ctx) == []
