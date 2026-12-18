"""
Demo for Step 1.8: take two verified findings (one single issue, one attack
chain), validate them against the shared contract, and write findings.json +
findings.sarif. Standalone mode -- no network, no live target needed.

Run from the software-security/ folder:
    python demo_export.py
"""

from agent.findings import Finding
from agent.verifier import VerifyResult
from agent.chain import ChainResult, chain_to_finding
from agent import exporter

RUN_ID = "11111111-1111-4111-8111-111111111111"

sqli = Finding(
    title="SQL injection in login bypasses authentication",
    module="web", target_asset="AST-WEB-01",
    cwe_id="CWE-89", stride_category="Elevation of Privilege",
    mitre_technique_id="T1190",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    verification=VerifyResult(
        verified=True, method="boolean_diff",
        evidence="Boolean-based blind SQLi: JWT marker present on TRUE, absent on FALSE.",
    ),
)

chain = chain_to_finding(
    ChainResult(
        verified_steps=[
            {"step": 1, "description": "SQLi login bypass", "cwe_id": "CWE-89",
             "evidence": "token returned"},
            {"step": 2, "description": "IDOR reads another user's basket",
             "cwe_id": "CWE-639", "evidence": "attacker saw owner's secret"},
        ],
        completed=True, stopped_at=None),
    target_asset="AST-WEB-01", title="SQLi -> IDOR account takeover",
)

json_path, sarif_path = exporter.write_reports([sqli, chain], RUN_ID, out_dir="out")
print(f"Validated 2 findings against the shared contract.")
print(f"  JSON  -> {json_path}")
print(f"  SARIF -> {sarif_path} (version 2.1.0)")
