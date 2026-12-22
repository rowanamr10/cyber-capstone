# Fundamentals of Cybersecurity (CNC 411): AI Blue Team defense pipeline

Collects logs from two firewalls (FortiGate, Cisco ASA), Windows/AD and Linux, turns them into one event
format, detects multi-stage attacks with rules and ML, explains every alert, contains threats safely
(SOAR), and reports MTTD/MTTC/MTTR to GRC.

## Architecture

```
FortiGate  Cisco ASA  Windows/AD  Linux (live Docker lab or replayed)
     \         |          |          /
      parsers + unified event schema (bad lines -> dead letter)
                        |
        correlation rules  +  Random Forest / Isolation Forest + SHAP
                        |
     triage: incidents, MITRE ATT&CK, severity  <---- GRC asset criticality (API-01)
                        |
     SOAR: guardrails -> human approval -> block_ip / isolate_host / disable_account
                        |                          (FortiGate, Cisco, Linux, Windows drivers)
     incidents + MTTD/MTTC/MTTR  ----> GRC (API-04)      Red findings ----> PoC re-test (WAF)
```

## Prerequisites

- Python 3.12, `pip install -r requirements.txt`
- Docker Desktop (only for the live lab and the container run)

## Run

```
python triage.py          # logs -> alerts -> incidents and briefs (out/briefs.md)
python respond.py         # containment: safe actions run, the rest wait for approval
python respond.py --approve A4 --by <name>      # also --reject / --rollback / --expire
python respond.py --request block_ip 10.10.0.5  # refused: protected domain controller
python export.py          # re-test Red PoCs, send incidents to GRC (run Red's run.py first)
python export.py --resolve AST-DC-01 --by <name>
python evaluate.py        # confusion matrix, threshold sweep, drift -> out/evaluation.md
python dashboard.py       # out/dashboard.html
python live.py            # replay a day: each attack is detected and contained as it happens
python -m pytest -q
```

Single steps: `simulate.py`, `normalize.py --raw out/sim`, `detect.py`, `ml_detect.py [--hide network]`.

## Live Linux lab

An isolated Docker network (no internet) with a target (`app-srv01`, 10.10.0.20) and an attacker (10.10.0.66).
The target has a weak password on purpose.

```
docker compose up -d --build target attacker
python live.py --follow out/lab --apply          # terminal 1: watch and contain
docker compose exec attacker bash /attack.sh     # terminal 2: SSH brute force -> sudo -> cron
docker compose down                              # when finished
```

`--apply` runs the account lock and nftables isolation inside the target. The lab has no FortiGate in the
network path, so the IP block goes to the mock only. Start a fresh lab (`down`, then `up`) before each run.

`docker compose run --rm blue` runs the batch pipeline in a container.

## Optional AI summaries

`python triage.py --llm` lets Claude write the incident summaries. Everything else works without it.
It needs `ant auth login   # or set ANTHROPIC_API_KEY`, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart .
It costs money, sends the (simulated) log lines to the API, and the default model `claude-opus-5-6`
(change with `BLUE_LLM_MODEL`, see `.env.example`) has 30-day data retention. Never use it with real logs.

## APIs

| Contract | Direction | What Blue does | Schema |
|---|---|---|---|
| API-01 `GET /api/v1/assets/profile` | GRC -> Blue | asset tier sets severity and who must approve (`--assets <URL or file>`) | `shared/schemas/asset_profile.schema.json` |
| API-02 `X-Exercise-Run-ID` | Red -> Blue | links incidents to the exercise run, never an ML feature | `shared/schemas/exercise_headers.schema.json` |
| API-03 findings | Red -> Blue | PoC requests are re-tested against virtual patches | `shared/schemas/finding.schema.json` |
| API-04 `POST /api/v1/incidents` | Blue -> GRC | one record per incident (`export.py --grc <URL>`) | `shared/schemas/incident.schema.json` |

## SOAR rules

| Case | What happens |
|---|---|
| Low-confidence incident | no action, analyst review only |
| Temporary IP block | automatic, expires after 60 minutes |
| Isolate host / disable account on a tier 3 or 4 asset | automatic |
| Same on a tier 1, 2 or unknown asset, or a privileged account | waits for a human |
| Gateway, domain controller, DNS, SIEM, GRC, `root`, `krbtgt`, outside the lab | refused and logged |
| More than 5 automatic actions in 10 minutes | waits for a human |

## Code map

| File | What it does | SRS |
|---|---|---|
| `schemas/event.schema.json`, `pipeline/parsers.py`, `pipeline/normalize.py` | one parser per source, validation, dead letter | M05-01..04 |
| `pipeline/simulate.py`, `pipeline/labels.py` | benign, noisy and attack logs with ground truth | M06-02, DEP-02 |
| `pipeline/rules.py` | correlation rules with evidence | M06-01 |
| `pipeline/features.py`, `pipeline/ml.py` | Random Forest, Isolation Forest, SHAP | M06-02, M06-03 |
| `pipeline/evaluate.py` | confusion matrix, sweep, drift ([results](EVALUATION.md)) | M06-05, E02-01 |
| `pipeline/triage.py`, `pipeline/llm.py`, `knowledge/attack_playbooks.json` | incidents, ATT&CK retrieval, checked summaries | M06-04 |
| `pipeline/soar.py`, `pipeline/adapters.py`, `knowledge/soar_policy.json` | vendor-neutral containment and guardrails | M07-01..03 |
| `pipeline/grc.py`, `pipeline/waf.py` | GRC integration, PoC re-test | M01-02..05, M07-04 |
| `pipeline/live.py`, `lab/` | real-time detection, live Linux attack | handout scope 4 |

## Limitations

- Network and Windows/AD telemetry is simulated; only the Linux scenario runs live.
- GRC, FortiGate and the WAF are mocks. Cisco and Windows commands are recorded, not run.
- The models learn from simulated days, so the test scores are optimistic. The drift test is the harder measure.
- A sure but wrong alert can block a normal workstation for 60 minutes (2 of 6 simulated days in replay mode).
- IDOR/BOLA cannot be patched by a signature rule.
