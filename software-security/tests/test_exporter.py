"""
Tests for agent/exporter.py (Step 1.8).

They prove the export gate (SRS M04-03 / M06): a verified finding becomes a
contract-valid JSON object and a SARIF 2.1.0 run, a chain exports as one finding
with its ordered steps, an unverified or malformed finding is refused, and
integrated mode POSTs to API-03 through the ScopedClient.
"""

import json

from agent.findings import Finding
from agent.verifier import VerifyResult
from agent.chain import ChainResult, chain_to_finding
from agent import exporter

RUN_ID = "11111111-1111-4111-8111-111111111111"


def web_finding():
    return Finding(
        title="SQL injection in login bypasses authentication",
        module="web", target_asset="AST-WEB-01",
        cwe_id="CWE-89", stride_category="Elevation of Privilege",
        mitre_technique_id="T1190",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        verification=VerifyResult(
            verified=True, method="boolean_diff",
            evidence="Boolean-based blind SQLi: marker present on TRUE, absent on FALSE.",
            details={"request": "POST /rest/user/login {email: ' OR 1=1--}"},
        ),
    )


def chain_finding():
    steps = [
        {"step": 1, "description": "SQLi login bypass", "cwe_id": "CWE-89",
         "evidence": "token returned"},
        {"step": 2, "description": "IDOR reads another user's basket",
         "cwe_id": "CWE-639", "evidence": "saw owner secret"},
    ]
    result = ChainResult(verified_steps=steps, completed=True, stopped_at=None)
    return chain_to_finding(result, "AST-WEB-01", "SQLi -> IDOR account takeover")


def test_single_finding_matches_the_shared_contract():
    obj = exporter.finding_to_json(web_finding(), RUN_ID,
                                   finding_id="22222222-2222-4222-8222-222222222222",
                                   timestamp_utc="2026-12-18T10:15:00Z")
    assert exporter.validate_finding(obj) == []
    assert obj["exploit_status"] == "verified"
    assert len(obj["chain_steps"]) == 1
    assert obj["verified_poc"]["verification_method"] == "boolean_diff"


def test_chain_exports_as_one_finding_with_ordered_steps():
    obj = exporter.finding_to_json(chain_finding(), RUN_ID)
    assert exporter.validate_finding(obj) == []
    assert obj["verified_poc"]["verification_method"] == "attack_chain"
    assert [s["step"] for s in obj["chain_steps"]] == [1, 2]


def test_unverified_finding_is_refused():
    f = web_finding()
    f.verification = VerifyResult(verified=False, method="boolean_diff",
                                  evidence="no reliable difference")
    try:
        exporter.finding_to_json(f, RUN_ID)
    except ValueError as e:
        assert "unverified" in str(e)
    else:
        raise AssertionError("expected finding_to_json to refuse an unverified finding")


def test_validator_catches_a_malformed_finding():
    obj = exporter.finding_to_json(web_finding(), RUN_ID)
    obj["cwe_id"] = "89"                 # missing the CWE- prefix
    obj["exploit_status"] = "claimed"    # not the required const
    obj["extra"] = "nope"                # additionalProperties is false
    errors = exporter.validate_finding(obj)
    assert any("cwe_id" in e for e in errors)
    assert any("exploit_status" in e for e in errors)
    assert any("extra" in e for e in errors)


def test_sarif_is_2_1_0_with_one_result_per_finding():
    objs, sarif = exporter.export_findings([web_finding(), chain_finding()], RUN_ID)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CNC418-RedAgent"
    assert len(run["results"]) == 2
    # rule ids are the distinct CWEs, result locations are the asset ids
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert "CWE-89" in rule_ids
    assert run["results"][0]["locations"][0]["logicalLocations"][0]["name"] == "AST-WEB-01"


def test_export_raises_and_writes_nothing_when_a_finding_is_bad(tmp_path):
    bad = web_finding()
    bad.cwe_id = "89"                    # breaks the contract
    try:
        exporter.write_reports([web_finding(), bad], RUN_ID, tmp_path)
    except ValueError as e:
        assert "contract" in str(e)
    else:
        raise AssertionError("expected write_reports to refuse a bad batch")
    assert not (tmp_path / "findings.json").exists()


def test_write_reports_standalone(tmp_path):
    json_path, sarif_path = exporter.write_reports([web_finding()], RUN_ID, tmp_path)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert data[0]["target_asset"] == "AST-WEB-01"
    assert sarif["version"] == "2.1.0"


def test_send_findings_posts_to_api_03():
    class FakeResponse:
        status_code = 201

    class FakeClient:
        def __init__(self):
            self.calls = []

        def post(self, url, json):
            self.calls.append((url, json))
            return FakeResponse()

    client = FakeClient()
    responses = exporter.send_findings([web_finding(), chain_finding()], RUN_ID,
                                       client, base_url="http://127.0.0.1:8000")
    assert len(responses) == 2
    assert all(url == "http://127.0.0.1:8000/api/v1/findings" for url, _ in client.calls)
    # only validated, verified findings were sent
    assert client.calls[0][1]["exploit_status"] == "verified"
