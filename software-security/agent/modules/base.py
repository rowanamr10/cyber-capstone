"""
Common interface for the four attack modules (SRS M02-02 .. M02-05).

A module only knows HOW to test one domain. The orchestrator (Step 1.6) decides
WHICH targets and modules to run and in what order.

The golden rule (anti-hallucination, M04-03) is enforced here, not in each
module: run() calls the module's probe(), then DROPS any candidate whose
verification did not pass, so an unverified guess can never become a Finding.
"""

from dataclasses import dataclass

from agent.findings import Finding


@dataclass
class Context:
    client: object          # ScopedClient
    state: object           # StateStore
    base_url: str
    target_asset: str       # asset_id
    listener: object = None     # OOBListener, for XSS/SSRF
    creds: dict = None          # {"user_a": "...", "user_b": "..."} labels only
    ask_llm: object = None      # callable(prompt)->str, for the LLM module


class AttackModule:
    name: str = "base"

    def probe(self, ctx: Context) -> list[Finding]:
        """Return candidate findings. Each MUST carry a VerifyResult."""
        raise NotImplementedError

    def run(self, ctx: Context) -> list[Finding]:
        verified = []
        for f in self.probe(ctx):
            outcome = "verified" if f.verification.verified else "failed"
            ctx.state.record_attempt(
                self.name, f.target_asset, None, f.title, outcome,
                note=f.verification.evidence[:120],
            )
            if f.verification.verified:
                if not f.chain_steps:
                    f.chain_steps = [f.as_step(1)]
                verified.append(f)
        return verified
