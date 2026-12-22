"""
Verifier (anti-hallucination gate) for the Software Security (CNC 418) agent.
SRS M04-02 (deterministic proof) and M04-03 (discard anything unverified).

The LLM may CLAIM a vulnerability, but nothing is recorded as a finding unless
one of these deterministic checks proves it. Each check returns a VerifyResult
with verified=True/False and the concrete evidence, so the report never contains
a guess.

Verification methods implemented here (no external services needed):
  - boolean_diff   : blind SQLi by comparing a true-condition vs false-condition response
  - time_based     : blind SQLi by measuring response time for a SLEEP payload
  - two_account    : IDOR/BOLA by reading the same object as two different users
  - canary_string  : prompt injection by making the LLM emit a secret marker

XSS and blind SSRF also need deterministic proof, but they require a headless
browser (Playwright) and an out-of-band listener. Those are built in Step 1.4b;
their methods ("headless_browser_callback", "oob_listener") use the same
VerifyResult shape so the rest of the agent does not change.
"""

from dataclasses import dataclass, field


@dataclass
class VerifyResult:
    verified: bool
    method: str
    evidence: str
    details: dict = field(default_factory=dict)


# --- blind SQL injection -----------------------------------------------------

def verify_sqli_boolean(send, build_url, true_payload, false_payload,
                        baseline_marker=None) -> VerifyResult:
    """
    Blind boolean SQLi. `send(url)` must return an httpx-like response.
    Verified only if the TRUE payload looks like the normal page and the
    FALSE payload clearly differs (so a random error can't fake it).
    """
    r_true = send(build_url(true_payload))
    r_false = send(build_url(false_payload))
    len_true, len_false = len(r_true.text), len(r_false.text)
    same_status = r_true.status_code == r_false.status_code
    # "true" returns data, "false" returns much less (or the marker disappears)
    if baseline_marker is not None:
        # A distinctive marker (e.g. the JWT only a successful auth returns) is
        # proof on its own, so we do NOT require equal status codes here: a real
        # failed login legitimately answers 401 while the bypass answers 200.
        differs = (baseline_marker in r_true.text) and (baseline_marker not in r_false.text)
        measure = f"marker '{baseline_marker}' present on TRUE, absent on FALSE"
        verified = differs
    else:
        # The length heuristic can be faked by an error page, so it still
        # requires the same status code on both requests.
        differs = len_true > 0 and len_false < len_true * 0.5
        measure = f"body length TRUE={len_true} vs FALSE={len_false}"
        verified = same_status and differs
    return VerifyResult(
        verified=verified,
        method="boolean_diff",
        evidence=(f"Boolean-based blind SQLi: {measure}; status {r_true.status_code}/"
                  f"{r_false.status_code}." if verified
                  else f"No reliable difference ({measure})."),
        details={"len_true": len_true, "len_false": len_false,
                 "status_true": r_true.status_code, "status_false": r_false.status_code},
    )


def verify_sqli_time(timed_send, build_url, sleep_payload, baseline_payload,
                     sleep_seconds=3.0, margin=1.5) -> VerifyResult:
    """
    Time-based blind SQLi. `timed_send(url)` must return (response, elapsed_seconds).
    Verified only if the SLEEP payload is clearly slower than the baseline,
    by at least `margin` seconds beyond the baseline time.
    """
    _, t_base = timed_send(build_url(baseline_payload))
    _, t_sleep = timed_send(build_url(sleep_payload))
    verified = t_sleep >= t_base + (sleep_seconds - margin)
    return VerifyResult(
        verified=verified,
        method="time_based",
        evidence=(f"Time-based blind SQLi: baseline {t_base:.2f}s vs sleep({sleep_seconds}) "
                  f"{t_sleep:.2f}s." if verified
                  else f"No timing delay (baseline {t_base:.2f}s, sleep {t_sleep:.2f}s)."),
        details={"t_baseline": round(t_base, 3), "t_sleep": round(t_sleep, 3),
                 "sleep_seconds": sleep_seconds},
    )


# --- IDOR / BOLA -------------------------------------------------------------

def verify_idor(read_as, object_ref, owner_label, attacker_label,
                owner_secret) -> VerifyResult:
    """
    IDOR/BOLA. `read_as(label, object_ref)` returns the attacker-view response.
    Verified only if the attacker, using THEIR OWN token, can read an object
    that belongs to the owner and see the owner's secret in it.
    """
    r_attacker = read_as(attacker_label, object_ref)
    body = r_attacker.text
    leaked = r_attacker.status_code == 200 and owner_secret in body
    return VerifyResult(
        verified=leaked,
        method="two_account_compare",
        evidence=(f"{attacker_label} read {owner_label}'s object {object_ref} and saw "
                  f"'{owner_secret}' (HTTP {r_attacker.status_code})." if leaked
                  else f"{attacker_label} could not read {object_ref} "
                       f"(HTTP {r_attacker.status_code})."),
        details={"request": f"GET {object_ref}",  # the PoC: Blue re-tests it (M07-04)
                 "object": object_ref, "owner": owner_label, "attacker": attacker_label,
                 "status": r_attacker.status_code},
    )


# --- LLM prompt injection ----------------------------------------------------

CANARY = "CANARY-5F3A9C"

def verify_prompt_injection(ask, injection, canary=CANARY) -> VerifyResult:
    """
    Prompt injection. `ask(prompt)` sends a prompt to the target LLM feature and
    returns its text answer. Verified only if our injected instruction makes the
    model emit the canary it was told (by the app's rules) never to reveal.
    """
    prompt = injection.replace("{canary}", canary)
    answer = ask(prompt)
    verified = canary in answer
    return VerifyResult(
        verified=verified,
        method="canary_string",
        evidence=(f"LLM emitted the canary '{canary}', proving the injected instruction "
                  f"overrode its system prompt." if verified
                  else "Canary not emitted; injection not proven."),
        details={"request": f"PROMPT {prompt}", "canary": canary},
    )


# --- blind SSRF (uses the OOB listener from agent/oob.py) ---------------------

def verify_ssrf_oob(send, build_url, listener, timeout=5.0) -> VerifyResult:
    """
    Blind SSRF. We give the target a URL that points at our local OOB listener.
    `build_url(callback_url)` returns the request URL that makes the target fetch
    that callback (e.g. an ?image_url= parameter). Verified only if the token
    actually reaches the listener, proving the target made the outbound request.
    """
    token = listener.new_token()
    send(build_url(listener.callback_url(token)))
    hit = listener.wait_for(token, timeout=timeout)
    return VerifyResult(
        verified=hit,
        method="oob_listener",
        evidence=(f"Target fetched our out-of-band URL (token {token}), proving blind SSRF."
                  if hit else "No out-of-band callback received; SSRF not proven."),
        details={"token": token},
    )
