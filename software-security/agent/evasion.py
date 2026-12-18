"""
WAF / rate-limit evasion for the Software Security (CNC 418) agent.
SRS E01-01 (stretch / bonus).

A real target often sits behind a Web Application Firewall (WAF) or a rate
limiter that blocks obvious payloads. This module lets the agent ADAPT inside
the authorised lab: when the target blocks or throttles us, it tries a small set
of well-known, deterministic payload transformations and backs off politely on
rate limits.

Two rules keep this honest and in scope:
  1. The hard-coded allowlist (agent/execution.py, M04-01) still applies -- every
     request goes through the ScopedClient, so evasion never reaches anything
     outside the lab (localhost + the Docker lab subnet).
  2. Verification is still mandatory (M04-03). Slipping a payload past a WAF does
     NOT make it a finding; the deterministic verifier must still prove it. So
     evasion changes WHICH request we send, never whether we believe the result.
"""

from __future__ import annotations

import time
from urllib.parse import quote

from agent.verifier import VerifyResult

# lowercased substrings that commonly appear on a WAF block page
WAF_MARKERS = (
    "access denied",
    "request blocked",
    "web application firewall",
    "mod_security",
    "forbidden",
    "blocked by",
)

_SQL_KEYWORDS = ("select", "union", "or", "and", "sleep", "from", "where")


def classify_response(response) -> str:
    """
    Decide how the target reacted: "ok", "rate_limited", "waf_blocked", or
    "server_error". Based on the status code, plus a body check so a WAF that
    returns 200 with a block page is still caught.
    """
    status = getattr(response, "status_code", 200)
    body = (getattr(response, "text", "") or "").lower()
    if status == 429:
        return "rate_limited"
    if status in (403, 406):
        return "waf_blocked"
    if status >= 500:
        return "server_error"
    if any(marker in body for marker in WAF_MARKERS):
        return "waf_blocked"
    return "ok"


def retry_after_seconds(response, default: float = 1.0) -> float:
    """Read the Retry-After header (seconds) if the target sent one."""
    headers = getattr(response, "headers", {}) or {}
    value = headers.get("Retry-After") or headers.get("retry-after")
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        return default


def mutate(payload: str) -> list[str]:
    """
    Produce an ordered list of payload variants to try, original first. These are
    classic, well-documented WAF-bypass transforms; they are deterministic and
    deduplicated so the agent tries each distinct form once.
    """
    variants = [payload]
    # 1. replace spaces with an inline SQL comment
    variants.append(payload.replace(" ", "/**/"))
    # 2. URL-encode the whole payload
    variants.append(quote(payload, safe=""))
    # 3. flip the case of SQL keywords (SELECT -> SeLeCt)
    variants.append(_flip_keyword_case(payload))
    # keep order, drop duplicates and anything equal to the original beyond [0]
    seen = set()
    ordered = []
    for v in variants:
        if v not in seen:
            seen.add(v)
            ordered.append(v)
    return ordered


def _flip_keyword_case(payload: str) -> str:
    out = payload
    for kw in _SQL_KEYWORDS:
        mixed = "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(kw))
        for form in (kw, kw.upper()):
            out = _replace_ci(out, form, mixed)
    return out


def _replace_ci(text: str, needle: str, repl: str) -> str:
    low, nlow = text.lower(), needle.lower()
    result, i = [], 0
    while True:
        j = low.find(nlow, i)
        if j == -1:
            result.append(text[i:])
            break
        result.append(text[i:j])
        result.append(repl)
        i = j + len(needle)
    return "".join(result)


def probe_with_evasion(attempt, payload: str, *, state=None, label: str = "evasion",
                       max_rate_retries: int = 3, sleep=time.sleep):
    """
    Try payload variants until one is BOTH accepted by the target AND verified.

    attempt(variant) -> (response, VerifyResult|None)
        The caller sends the variant through the ScopedClient and returns the raw
        response (so we can tell a block/throttle apart) and the deterministic
        verification result.

    Behaviour:
      - rate_limited  -> back off for Retry-After seconds and retry the variant
        (bounded by max_rate_retries), then move on,
      - waf_blocked / server_error -> try the next variant,
      - ok + verified -> stop and return it.

    Returns (VerifyResult, winning_variant | None). If nothing is both accepted
    and verified, returns an unverified result -- never a false positive.
    """
    for variant in mutate(payload):
        retries = 0
        while True:
            response, result = attempt(variant)
            kind = classify_response(response)
            if kind == "rate_limited" and retries < max_rate_retries:
                sleep(retry_after_seconds(response))
                retries += 1
                continue
            break

        verified = result is not None and result.verified
        if state is not None:
            outcome = "verified" if verified else (kind if kind != "ok" else "failed")
            state.record_attempt(label, variant, None, label, outcome,
                                 note=f"evasion variant, target said {kind}")

        if kind in ("waf_blocked", "rate_limited", "server_error"):
            continue
        if verified:
            result.details = {**result.details, "evasion_variant": variant}
            return result, variant

    return VerifyResult(
        verified=False, method="evasion",
        evidence="No payload variant was both accepted by the target and verified.",
    ), None
