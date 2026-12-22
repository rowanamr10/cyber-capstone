# Fundamentals of Cybersecurity (CNC 411): AI Blue Team defense pipeline

Collects logs from firewalls (FortiGate, Cisco ASA), Windows/AD and Linux, normalizes them into one
event format, detects attacks with rules + ML, explains every alert, and contains threats safely (SOAR).
Sends incident records (MTTD/MTTC/MTTR) to GRC via API-04 (`shared/schemas/incident.schema.json`).

## Layout (grows step by step)
- `schemas/event.schema.json` – unified event format every parser outputs (SRS M05-04)
- `samples/raw/` – small example raw logs, one file per source
- `pipeline/parsers.py` – one parser per source (FortiGate, Cisco ASA, Windows, Linux syslog, auditd)
- `pipeline/normalize.py` – asset mapping, schema validation, dead-letter
- `pipeline/simulate.py` – generates benign + 3 multi-stage attack scenarios as raw vendor logs + `ground_truth.json`
- `pipeline/labels.py` – labels events from ground truth (window + attacker indicators), scenario split, strips exercise_run_id before ML (DEP-02)
- `pipeline/rules.py` – correlation rules with evidence: spraying, SSH brute force, Kerberoasting, ARP poisoning, sudo shell, cron persistence (M06-01)
- `pipeline/features.py` – behaviour numbers per source over 60 s; never IPs, names or exercise_run_id
- `pipeline/ml.py` – Random Forest (known attacks) + Isolation Forest (trained on normal only, for unseen ones), SHAP explanations (M06-02, M06-03). Only "high" confidence may later act without a human

- `pipeline/evaluate.py` – confusion matrix (rules / ML / hybrid), threshold sweep, noisy and changed-attack tests (M06-05, E02-01). Results: [EVALUATION.md](EVALUATION.md)
- `pipeline/triage.py` + `knowledge/attack_playbooks.json` – groups alerts into incidents, severity from GRC asset tier, retrieves ATT&CK playbooks, writes briefs, rejects AI summaries that cite evidence that does not exist (M06-04)
- `pipeline/llm.py` – optional Claude summary (`--llm`); log lines are treated as untrusted data

- `pipeline/soar.py` + `knowledge/soar_policy.json` – containment policy: protected infrastructure, human approval, rate cap, expiry and rollback (M07-02, M07-03)
- `pipeline/adapters.py` – one driver per vendor (FortiGate REST, Cisco ASA, Linux, Windows) behind three intents (M07-01); `pipeline/mock_fortigate.py` is the lab firewall

- `pipeline/grc.py` – asset profiles from GRC (API-01), links incidents to Red exercise runs (API-02), sends incidents with MTTD/MTTC/MTTR (API-04, M01-05); `pipeline/mock_grc.py` stands in for GRC
- `pipeline/waf.py` + `knowledge/virtual_patches.json` – re-tests Red PoCs against virtual patches (M07-04)

## Run
```
pip install -r requirements.txt    # once
python simulate.py                 # -> out/sim/ (raw logs + ground_truth.json)
python normalize.py --raw out/sim  # -> out/events.jsonl, out/dead_letter.jsonl
python detect.py                   # simulate + normalize + label + rules -> out/alerts.jsonl
python ml_detect.py                # train on other days, detect on a new one -> out/ml_alerts.jsonl
python ml_detect.py --hide network # same, but the models never saw the network attack
python evaluate.py                 # detection results for the report -> out/evaluation.md
python triage.py                   # alerts -> incidents + briefs -> out/briefs.md
python triage.py --llm             # optional: Claude writes the summaries
python respond.py                  # containment plan: safe actions run, the rest wait for approval
python respond.py --approve A2 --by <name>    # also --reject / --rollback / --expire
python respond.py --request block_ip 10.10.0.5   # refused: protected domain controller
python export.py                   # Red PoC re-test + incidents -> GRC
python export.py --resolve AST-LNX-01 --by <name>
python -m pytest -q
```

`--llm` needs `ant auth login   # or set ANTHROPIC_API_KEY`, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart .
It costs money, sends the (simulated) log lines to the API, and the default model `claude-opus-5-6`
(change with `BLUE_LLM_MODEL`) has 30-day data retention. Never use it with real logs.
- `tests/` – `python -m pytest -q`

## SOAR rules (python respond.py)

| Case | What happens |
|---|---|
| Low-confidence incident | no action, analyst review only |
| Temporary IP block | automatic, expires after 60 minutes |
| Isolate host / disable account on a tier 3 or 4 asset | automatic |
| Same on a tier 1, 2 or unknown asset, or a privileged account | waits for a human |
| Gateway, domain controller, DNS, SIEM, GRC, `root`, `krbtgt`, outside the lab | refused and logged |
| More than 5 automatic actions in 10 minutes | waits for a human |

Only the FortiGate calls are really sent (to the mock). Cisco, Linux and Windows commands are recorded, not run.

## Integration (python export.py)

- Run `python run.py` in `software-security/` first, so there are Red findings to re-test.
- MTTD comes from the log timeline. MTTC and MTTR are the real response time, including waiting for approval.
- The exercise run id is added after detection and is never an ML feature (DEP-02).
- The attack logs are simulated, so the run id comes from the simulator's ground truth, not from HTTP headers.
- The WAF is simulated: the rules are checked against the PoC requests, not deployed in front of Juice Shop.
- IDOR/BOLA stays `open`: a signature rule cannot check who owns an object, so the code has to be fixed.
