"""
Tests for agent/evasion.py (Step 1.9, SRS E01-01).

They prove the agent adapts to a WAF / rate limiter WITHOUT weakening the
anti-hallucination gate: a blocked raw payload is retried as variants, rate
limits are backed off, a variant that is accepted but not verified is NOT
reported, and if everything is blocked the result is an honest "not verified".
"""

from agent.verifier import VerifyResult
from agent import evasion


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


def test_classify_response():
    assert evasion.classify_response(FakeResponse(200, "ok")) == "ok"
    assert evasion.classify_response(FakeResponse(429)) == "rate_limited"
    assert evasion.classify_response(FakeResponse(403)) == "waf_blocked"
    assert evasion.classify_response(FakeResponse(500)) == "server_error"
    # a 200 that is really a block page
    assert evasion.classify_response(FakeResponse(200, "Access Denied")) == "waf_blocked"


def test_retry_after_parsing():
    assert evasion.retry_after_seconds(FakeResponse(429, headers={"Retry-After": "2"})) == 2.0
    assert evasion.retry_after_seconds(FakeResponse(429), default=0.5) == 0.5


def test_mutate_gives_distinct_variants_original_first():
    variants = evasion.mutate("' OR 1=1--")
    assert variants[0] == "' OR 1=1--"
    assert len(variants) == len(set(variants))
    # the space->comment variant is present
    assert "'/**/OR/**/1=1--" in variants
    # URL-encoded variant is present
    assert "%27%20OR%201%3D1--" in variants


def test_waf_blocks_raw_but_an_encoded_variant_is_accepted_and_verified():
    raw = "' OR 1=1--"

    def attempt(variant):
        if variant == raw:
            return FakeResponse(403, "Request blocked"), None
        # any transformed variant gets through and verifies
        return FakeResponse(200, "token"), VerifyResult(
            verified=True, method="boolean_diff", evidence="SQLi confirmed")

    result, winner = evasion.probe_with_evasion(attempt, raw)
    assert result.verified
    assert winner != raw
    assert result.details["evasion_variant"] == winner


def test_rate_limit_is_backed_off_then_succeeds():
    calls = {"n": 0}
    slept = []

    def attempt(variant):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(429, headers={"Retry-After": "2"}), None
        return FakeResponse(200, "token"), VerifyResult(
            verified=True, method="boolean_diff", evidence="ok")

    result, winner = evasion.probe_with_evasion(
        attempt, "' OR 1=1--", sleep=lambda s: slept.append(s))
    assert result.verified
    assert slept == [2.0]            # honoured the Retry-After once


def test_accepted_but_not_verified_is_not_reported():
    # the target accepts everything (200) but the verifier never confirms
    def attempt(variant):
        return FakeResponse(200, "normal page"), VerifyResult(
            verified=False, method="boolean_diff", evidence="no difference")

    result, winner = evasion.probe_with_evasion(attempt, "' OR 1=1--")
    assert not result.verified
    assert winner is None


def test_everything_blocked_returns_honest_failure():
    def attempt(variant):
        return FakeResponse(403, "Access Denied"), None

    result, winner = evasion.probe_with_evasion(attempt, "' OR 1=1--")
    assert not result.verified
    assert winner is None
    assert "No payload variant" in result.evidence
