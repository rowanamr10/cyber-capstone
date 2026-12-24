# Messages between the systems

The schemas are in `shared/schemas/`. Both the sender and GRC check every message against them.

| Contract | From, to | Request | Good answer | Refused |
|---|---|---|---|---|
| API-01 | GRC to Red and Blue | `GET /api/v1/assets/profile` | 200 | |
| API-02 | Red to Blue | headers `X-Exercise-Run-ID`, `X-Attack-Stage` on every request | | |
| API-03 | Red to GRC | `POST /api/v1/findings` | 201 new, 200 already known or older than what we know | 422 with the reason |
| API-04 | Blue to GRC | `POST /api/v1/incidents` | 201 new, 200 already known, updated, or older than what we know | 422 with the reason |

## Who owns what

| Data | Owner | The others |
|---|---|---|
| assets, tiers, risk scores, signatures | GRC | read only |
| findings and their proof | Red | Blue re-tests them, GRC scores them |
| alerts, incidents, actions, virtual patches | Blue | GRC scores them |

## Shared ids

| Id | Made by | Used for |
|---|---|---|
| `asset_id` (AST-WEB-01) | GRC | the same name in all three systems |
| `exercise_run_id` (UUID) | Red, one per run | links requests, findings, incidents and the journal |
| `finding_id` (UUID) | Red | one proven weakness in one run |
| `incident_id` (UUID) | Blue | one incident. For a re-test it is calculated from the `finding_id`, so GRC can match the two |

All times are UTC and end with `Z`. A time more than 5 minutes in the future is refused.

## Delivery

Every message is delivered at least once. The sender keeps it in `red_queue.json` or `blue_queue.json` until GRC answers 200, 201
or 422. No answer or 5xx means "try again". Because the ids are stable, a repeated message changes nothing.

GRC keeps the newest status of an incident. Newer means a later `timestamp_utc`, or the same one with a larger `mttr_sec`.

## Life of a finding and of an incident

```mermaid
stateDiagram-v2
  [*] --> verified: Red's test proves it
  verified --> refused: GRC answers 422 (unverified, unknown asset, wrong shape)
  verified --> known: GRC answers 201, the inherent risk goes up
  known --> known: the same message again, 200, nothing changes
  known --> mitigated: Blue's re-test is blocked, the residual risk goes down
  known --> open: Blue's re-test is not blocked, the risk stays
```

```mermaid
stateDiagram-v2
  [*] --> open: alert
  open --> contained: automatic action
  open --> pending_approval: the action needs a person
  pending_approval --> contained: approved
  pending_approval --> open: rejected
  contained --> mitigated: resolved
```

## Examples (from one run, shortened)

Finding, `POST /api/v1/findings`:

```json
{
  "finding_id": "3a5c880e-2b4e-43b2-8893-9339ad5f314a",
  "exercise_run_id": "9f89106f-c7e3-4dc9-bc9b-a2440913d744",
  "target_asset": "AST-WEB-01",
  "cwe_id": "CWE-89",
  "stride_category": "Elevation of Privilege",
  "mitre_technique_id": "T1190",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "exploit_status": "verified",
  "verified_poc": {"verification_method": "boolean_diff",
                   "request": "POST /rest/user/login {\"email\": \"' OR 1=1--\", \"password\": \"x\"}",
                   "evidence": "marker '\"token\"' present on TRUE, absent on FALSE; status 200/401."},
  "chain_steps": [{"step": 1, "description": "SQL injection in login bypasses authentication", "cwe_id": "CWE-89",
                   "evidence": "..."}],
  "timestamp_utc": "2026-12-24T22:19:13Z"
}
```

Answer 201. It names every risk that changed, with all scores before and after:

```json
{"id": "3a5c880e-2b4e-43b2-8893-9339ad5f314a", "status": "new", "linked_to_a_risk": true,
 "changes": [{"risk_id": "R-01", "title": "Customer data stolen through the online shop",
              "before": {"residual": {"weakness": 3, "score": 48}}, "after": {"residual": {"weakness": 5, "score": 61}}}]}
```

Incident, `POST /api/v1/incidents`:

```json
{
  "incident_id": "315c5ab5-5c9b-5c08-b793-d5946fbf7d7e",
  "exercise_run_id": "9f89106f-c7e3-4dc9-bc9b-a2440913d744",
  "target_asset": "AST-WEB-01",
  "mitre_technique_id": "T1190",
  "mttd_sec": 1, "mttc_sec": 0, "mttr_sec": 0,
  "containment_action": "block_ip",
  "residual_status": "contained",
  "explanation": "Stages T1190. 3 request(s) from 127.0.0.66 to AST-WEB-01 match VP-SQLI-01 ... Actions: block_ip 127.0.0.66: active.",
  "timestamp_utc": "2026-12-24T22:19:13Z"
}
```

An unverified finding, answer 422:

```json
{"detail":"exploit_status: 'verified' was expected"}
```
