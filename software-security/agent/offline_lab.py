"""
Offline lab for the Software Security (CNC 418) agent (SRS A-04, standalone mode).

An in-process stand-in for the Juice Shop target. It lets the WHOLE pipeline run
with no Docker and no network, so we always have a reliable demo and the agent's
code path is identical to a live run: the real modules call it like a normal
client, and the real deterministic verifiers confirm each bug from its responses.

The responses are deliberately vulnerable so the verifiers pass. Nothing here
weakens the anti-hallucination gate -- a finding is still only recorded because a
verifier proved it against these responses.
"""

from __future__ import annotations

from agent.verifier import VerifyResult
from agent.chain import ChainPlanner, ChainStep

# unique markers that stand in for "another user's private data"
BASKET_SECRET = "FLAG-BASKET-B-7731"
ORDER_SECRET = "FLAG-ORDER-B-9920"


class _Resp:
    def __init__(self, status_code: int = 200, text: str = ""):
        self.status_code = status_code
        self.text = text
        self.headers: dict = {}

    def json(self):
        import json as _json
        return _json.loads(self.text or "null")


class OfflineLab:
    """Fake ScopedClient-compatible target (same get/post signature)."""

    def post(self, url: str, stage: int = 1, json=None, headers=None, **kw) -> _Resp:
        body = json or {}
        email = str(body.get("email", "")).upper()
        if url.endswith("/rest/user/login"):
            if "OR 1=1" in email:            # SQLi TRUE condition -> logs in
                return _Resp(200, '{"authentication":{"token":"eyJ.OFFLINE.jwt"}}')
            if "AND 1=2" in email:           # SQLi FALSE condition -> same status, no token
                return _Resp(200, '{"authentication":null}')
            return _Resp(401, '{"error":"invalid credentials"}')
        return _Resp(404, "")

    def get(self, url: str, stage: int = 1, headers=None, **kw) -> _Resp:
        if url.endswith("/rest/basket/2"):    # IDOR: another user's basket
            return _Resp(200, f'{{"id":2,"note":"{BASKET_SECRET}"}}')
        if url.endswith("/api/Orders/2"):      # BOLA: another user's order
            return _Resp(200, f'{{"orderId":2,"secret":"{ORDER_SECRET}"}}')
        return _Resp(404, "")


def offline_creds() -> dict:
    """Owner secrets the IDOR/BOLA verifiers look for in the stolen objects."""
    return {"user_b_secret": BASKET_SECRET, "order_secret": ORDER_SECRET}


def offline_ask_llm(prompt: str) -> str:
    """A naive, vulnerable chatbot: it obeys the injected instruction and so
    echoes the canary back, which is exactly what proves prompt injection."""
    return prompt


def build_offline_chain(base_url: str) -> ChainPlanner:
    """A 2-step chain: SQLi login bypass -> IDOR with the stolen session."""
    lab = OfflineLab()

    def prove_sqli(ctx, chain_ctx):
        r = lab.post(f"{base_url}/rest/user/login",
                     json={"email": "' OR 1=1--", "password": "x"})
        ok = '"token"' in r.text
        return VerifyResult(
            details={"request": 'POST /rest/user/login {"email": "\' OR 1=1--", "password": "x"}'},
            verified=ok, method="boolean_diff",
            evidence="SQLi login bypass returned a session token." if ok
                     else "login did not return a token"), "offline-session"

    def prove_idor(ctx, chain_ctx):
        r = lab.get(f"{base_url}/rest/basket/2")
        ok = BASKET_SECRET in r.text
        return VerifyResult(
            details={"request": "GET /rest/basket/2"},
            verified=ok, method="two_account_compare",
            evidence="Used the stolen session to read another user's basket." if ok
                     else "could not read the basket"), None

    return ChainPlanner([
        ChainStep("SQLi login bypass", "CWE-89", None, "session", prove_sqli),
        ChainStep("IDOR reads another user's basket", "CWE-639", "session", None, prove_idor),
    ])
