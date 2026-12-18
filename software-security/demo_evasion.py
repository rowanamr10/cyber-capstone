"""
Demo for Step 1.9 (SRS E01-01): a fake target behind a WAF blocks the raw SQLi
payload (403) but lets a transformed variant through, where the verifier then
confirms it. No network, no real target needed.

Run from the software-security/ folder:
    python demo_evasion.py
"""

from agent.verifier import VerifyResult
from agent import evasion


class FakeResponse:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text
        self.headers = {}


RAW = "' OR 1=1--"
seen = []


def attempt(variant):
    seen.append(variant)
    if variant == RAW:
        return FakeResponse(403, "Request blocked by Web Application Firewall"), None
    # the WAF misses the transformed form; the verifier then proves the bug
    return FakeResponse(200, "token"), VerifyResult(
        verified=True, method="boolean_diff",
        evidence="Boolean-based blind SQLi confirmed after WAF evasion.")


result, winner = evasion.probe_with_evasion(attempt, RAW)
print("Variants tried, in order:")
for v in seen:
    print("  -", v)
print()
print("Raw payload was WAF-blocked; agent adapted.")
print("Winning variant :", winner)
print("Verified        :", result.verified, "(still proven deterministically)")
