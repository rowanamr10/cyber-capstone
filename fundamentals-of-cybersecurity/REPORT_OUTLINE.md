# Report outline (8-10 page PDF)

Write it in your own words. The bullets are the facts from the code; add screenshots where noted.

## Cover
Project title, CNC 411, full names and IDs of all three members.

## 1. Overview and architecture (1.5 pages)
- Problem: many log formats, alert fatigue, slow and risky response.
- The diagram from README.md, and the Red-Blue-GRC data flow (API-01..04).

## 2. Tools, models and environment (1 page)
- Python 3.12, scikit-learn (Random Forest, Isolation Forest), SHAP, TF-IDF retrieval, optional Claude API.
- Docker lab: isolated network 10.10.0.0/24, Linux target and attacker.
- FortiGate REST (mock), Cisco ASA `shun`, Linux `usermod`/`nft`, Windows `Disable-ADAccount`.

## 3. Engineering decisions (2 pages, handout Section 4)
| Question | Our answer |
|---|---|
| Unified schema | one JSON event (`schemas/event.schema.json`), one parser per source, dead letter for bad lines |
| High-signal artifacts | Windows 4625 / 4769 (RC4), SSH auth failures, sudo shells, crontab changes, ARP changes, DNS query names |
| Endpoint performance | only built-in logs are read; we did **not** measure CPU/RAM overhead |
| Rules vs ML | rules for exact patterns; ML for behaviour (DNS entropy and length, login rates) |
| Dataset | simulated days: benign, noisy-normal and 3 attacks; train, validation and test days are separate |
| LLM/RAG triage | retrieve the ATT&CK playbook, template brief, optional LLM text checked against the evidence |
| False positives and self-DoS | thresholds from a sweep (0.5 alert, 0.8 automatic), protected list, approval, rate cap, TTL, rollback |
| Vendor abstraction | three intents; drivers in `pipeline/adapters.py` |
| Windows vs Linux containment | disable the AD account / lock the Linux user and isolate with nftables |
| Human in the loop | tier 1/2/unknown and privileged accounts; the approver sees the reason and evidence ids |
| Attack simulation | S1 ARP -> DNS tunnelling, S2 spraying -> Kerberoasting, S3 brute force -> sudo -> cron |
| Integration | GRC tier in, exercise run id correlation, PoC re-test, API-04 out |

## 4. Detection results and explainability (2 pages)
- Copy the tables from EVALUATION.md. Hybrid on test days: precision 0.952, recall 0.987, F1 0.969, accuracy 0.987.
- Noisy-normal false alarms, drift test, the slow-Kerberoasting blind spot, threshold trade-off.
- One alert with its rule reason, one with SHAP features, one incident brief (screenshot).

## 5. Response and safety (1 page)
- The SOAR rules table, a refused request, a pending approval, a rollback (screenshots).
- Live lab: before (login works) and after (access denied) from `attack.sh`.
- Unnecessary containment: in replay mode a normal workstation was blocked on 2 of 6 simulated days.

## 6. Architecture decision records (0.5 page)
1. Replayed logs plus a Linux Docker lab instead of VMs (no vendor licences or Windows VMs).
2. The LLM writes text only; code decides severity and actions (A-03).
3. Confidence gates automation; unsure alerts go to a human.
4. Mocks for GRC and FortiGate behind the real contracts, so they can be swapped.

## 7. Cost (short)
- Everything runs offline at no cost. With `--llm`, one day has 3 confirmed incidents, roughly 8,000 input
  tokens: an **estimate** of about $0.10 per run with `claude-opus-5-6`. We have not measured a real call.

## 8. Changes from the proposal and limitations (0.5 page)
- Not used: Wazuh, Sysmon, Redis Streams, PostgreSQL, FastAPI, Atomic Red Team, CALDERA.
- Sigma-style rules are written in Python, the schema is OCSF-like but simplified, the dashboard is a static page.
- Not measured: CPU/RAM overhead, mean and standard deviation over repeated runs.
- The limitations list in README.md.

## 9. Deployment guide and division of work (1 page)
- README.md commands, `.env.example`, API table.
- Who did what (write it honestly; each member must be able to explain all the code).
