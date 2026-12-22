"""
Attack-chain planner for the Software Security (CNC 418) agent. SRS M03-03 (mandatory).

A chain is an ordered sequence of VERIFIED steps where each step produces
something the next one needs. The planner:
  - runs a step only if its precondition is available,
  - runs the step's own deterministic verification,
  - counts the step as done ONLY if it is verified (anti-hallucination still
    applies inside a chain), and records what it unlocked,
  - stops at the first step that cannot be verified.

A chain counts for the grade only if at least 2 steps are verified end-to-end.
The result is one Finding whose chain_steps lists the ordered, proven steps,
ready for the JSON/SARIF exporter (Step 1.8).

Example chain against Juice Shop:
  step 1  SQL-injection login bypass  -> unlocks an authenticated session
  step 2  IDOR with that session      -> reads another user's basket
"""

from dataclasses import dataclass, field
from typing import Callable

from agent.findings import Finding
from agent.verifier import VerifyResult


@dataclass
class ChainStep:
    title: str
    cwe_id: str
    requires: str | None            # key that must be in the chain context, or None
    provides: str | None            # key this step adds to the chain context when verified
    # prove(ctx, chain_ctx) -> (VerifyResult, unlocked_value)
    prove: Callable[[object, dict], tuple]


@dataclass
class ChainResult:
    verified_steps: list[dict]      # ordered step dicts (step, description, cwe_id, evidence)
    completed: bool                 # True if every planned step verified
    stopped_at: str | None          # title of the step that broke the chain, if any
    requests: list[str] = field(default_factory=list)   # PoC request of each verified step

    @property
    def length(self) -> int:
        return len(self.verified_steps)


class ChainPlanner:
    def __init__(self, steps: list[ChainStep]):
        self.steps = steps

    def run(self, ctx, state=None) -> ChainResult:
        chain_ctx: dict = {}
        verified: list[dict] = []
        requests: list[str] = []
        for i, step in enumerate(self.steps, start=1):
            if step.requires and step.requires not in chain_ctx:
                return ChainResult(verified, completed=False, stopped_at=step.title)
            result, unlocked = step.prove(ctx, chain_ctx)
            outcome = "verified" if result.verified else "failed"
            if state is not None:
                state.record_attempt("chain", step.title, None, step.title, outcome,
                                     note=result.evidence[:120])
            if not result.verified:
                return ChainResult(verified, completed=False, stopped_at=step.title)
            verified.append({"step": i, "description": step.title,
                             "cwe_id": step.cwe_id, "evidence": result.evidence})
            if result.details.get("request"):
                requests.append(result.details["request"])
            if step.provides:
                chain_ctx[step.provides] = unlocked
            if state is not None:
                state.add_chain_link(step.title, step.cwe_id, result.evidence,
                                     unlocks=step.provides)
        return ChainResult(verified, completed=True, stopped_at=None, requests=requests)


def chain_to_finding(result: ChainResult, target_asset: str, title: str,
                     stride="Elevation of Privilege", mitre="T1190",
                     cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N") -> Finding | None:
    """Turn a completed 2+-step chain into one Finding. Returns None if too short."""
    if result.length < 2:
        return None
    last = result.verified_steps[-1]
    summary = VerifyResult(
        verified=True, method="attack_chain",
        evidence=f"{result.length}-step chain verified end to end: "
                 + " -> ".join(s["description"] for s in result.verified_steps),
        details={"request": "\n".join(result.requests)} if result.requests else {},
    )
    return Finding(
        title=title, module="chain", target_asset=target_asset,
        cwe_id=last["cwe_id"], stride_category=stride, mitre_technique_id=mitre,
        cvss_vector=cvss, verification=summary, chain_steps=result.verified_steps,
    )
