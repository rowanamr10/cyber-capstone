# Fundamentals of Cybersecurity (CNC 411): AI Blue Team defense pipeline

Collects logs from firewalls (FortiGate, Cisco ASA), Windows/AD and Linux, normalizes them into one
event format, detects attacks with rules + ML, explains every alert, and contains threats safely (SOAR).
Sends incident records (MTTD/MTTC/MTTR) to GRC via API-04 (`shared/schemas/incident.schema.json`).

## Layout (grows step by step)
- `schemas/event.schema.json` – unified event format every parser outputs (SRS M05-04)
- `samples/raw/` – small example raw logs, one file per source
- `pipeline/` – parsers, detection, ML, explanations, SOAR (next steps)
- `tests/` – `python -m pytest -q`
