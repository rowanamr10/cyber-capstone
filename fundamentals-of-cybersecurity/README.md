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

## Run
```
python simulate.py                 # -> out/sim/ (raw logs + ground_truth.json)
python normalize.py --raw out/sim  # -> out/events.jsonl, out/dead_letter.jsonl
python detect.py                   # simulate + normalize + label + rules -> out/alerts.jsonl
python -m pytest -q
```
- `tests/` – `python -m pytest -q`
