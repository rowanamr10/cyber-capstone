"""
Finding data model for the Software Security (CNC 418) agent.

A Finding is created ONLY from a verified result (see agent/verifier.py). Its
fields line up with shared/schemas/finding.schema.json, so the exporter in
Step 1.8 can turn it into JSON/SARIF without reshaping anything.
"""

from dataclasses import dataclass, field

from agent.verifier import VerifyResult


@dataclass
class Finding:
    title: str
    module: str                     # web | logic | llm | api
    target_asset: str               # asset_id, e.g. AST-WEB-01
    cwe_id: str                     # e.g. CWE-89
    stride_category: str
    mitre_technique_id: str         # e.g. T1190
    cvss_vector: str
    verification: VerifyResult
    # one dict per step; a single-issue finding has one step, a chain has more
    chain_steps: list[dict] = field(default_factory=list)

    def as_step(self, step: int) -> dict:
        """Represent this finding as one ordered step of a chain (M04-04)."""
        return {
            "step": step,
            "description": self.title,
            "cwe_id": self.cwe_id,
            "evidence": self.verification.evidence,
        }
