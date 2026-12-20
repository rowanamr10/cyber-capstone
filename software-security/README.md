# Software Security (CNC 418): AI Red Team Agent

An AI-assisted autonomous penetration-testing agent for a **scoped, authorised
lab** (OWASP Juice Shop). It plans an engagement, runs attack modules, **proves**
every vulnerability deterministically, chains findings into a multi-step attack,
and exports a report in the shared contract (JSON) and in **SARIF 2.1.0**.

> **Authorised use only.** This tool runs against our own lab (localhost + the
> Docker lab subnet) and refuses everything else. See **Safety & scope** below.

---

## The one idea that matters: no hallucinated findings

The LLM is a **planner only** — it suggests what to try and in what order. It
never decides whether a vulnerability exists. A finding is recorded **only** when
a deterministic verifier proves it (a boolean/time SQLi difference, a two-account
read, a canary string, or an out-of-band callback). Anything unproven is dropped.

Because of this gate, **precision is 100% and the false-positive rate is 0% by
construction** (SRS M04-03).

---

## Safety & scope (SRS M04-01, M03-04, M01-03)

Every request goes through `agent/execution.py` (`ScopedClient`), which enforces:

- **Hard-coded allowlist** — only `127.0.0.0/8`, the Docker lab `172.20.0.0/24`,
  and the literal host `localhost`. The list is a constant; nothing at runtime
  (not the LLM, not a config file) can widen it. Hostnames are rejected so DNS
  can't be tricked into resolving outside the lab.
- **Rate limit & request budget** — at most 5 requests/second and 500 per run.
- **Exercise tagging** — every request carries `X-Exercise-Run-ID` and
  `X-Attack-Stage` (API-02), so the Blue team can correlate.
- **Audit log** — every request, allowed or blocked, is written to
  `audit_log.jsonl`.

---

## Architecture

```
run.py                      CLI entry point (offline / live)
└── agent/
    ├── execution.py        ScopedClient: the ONLY thing that touches the network
    ├── state.py            SQLite memory: endpoints, credentials, attempts, chain
    ├── planner.py          orders targets by GRC criticality; LLM may reorder
    ├── llm_client.py       Anthropic SDK (planner only); offline fallback
    ├── verifier.py         deterministic proofs (the anti-hallucination gate)
    ├── oob.py / browser.py out-of-band listener + headless browser (XSS/SSRF)
    ├── modules/            web (SQLi/XSS), logic (IDOR), api (BOLA), llm (prompt injection)
    ├── chain.py            multi-step attack chain (2+ verified steps)
    ├── evasion.py          WAF / rate-limit adaptation (still requires verification)
    ├── exporter.py         -> findings.json (API-03) + findings.sarif (SARIF 2.1.0)
    ├── runner.py           the full pipeline + metrics
    └── metrics.py          detection rate, precision, FP rate, chain, timing
```

**Pipeline:** plan → attack + verify → chain → export → metrics.

---

## Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell
pip install -r requirements.txt
playwright install chromium          # for XSS/SSRF verification (live)
# optional, for the LLM planner (the agent runs fine offline without it):
pip install anthropic==0.69.0
# then copy .env.example to .env and set ANTHROPIC_API_KEY
```

The live lab (Juice Shop) runs in Docker:

```powershell
cd lab
docker compose up -d                 # Juice Shop on http://127.0.0.1:3000
```

---

## How to run

**Offline (no Docker, no network — the reliable demo):**
```powershell
python run.py
```
Runs the whole pipeline against an in-process lab and writes the artifacts.
Produces 5 verified findings (SQLi, IDOR, BOLA, prompt injection) plus a 2-step
attack chain.

**Live (against the running Juice Shop):**
```powershell
python run.py --live                 # default target http://127.0.0.1:3000
python demo_state.py                 # (optional) seed the two test accounts for IDOR/BOLA
```

**Build the report metrics (after a run):**
```powershell
python make_report.py                # -> out/metrics.md and out/metrics.csv
```

---

## Outputs (in `out/`, git-ignored)

| File | What it is |
|---|---|
| `findings.json` | Verified findings in the shared contract (API-03: Red → GRC, Blue) |
| `findings.sarif` | Same findings in SARIF 2.1.0 (ingestible by standard tools) |
| `run_summary.json` | Raw run metrics |
| `metrics.md` / `metrics.csv` | Report-ready metrics table |

---

## SRS coverage

| SRS | Where |
|---|---|
| M01-03 exercise tagging | `execution.py` (X-Exercise-Run-ID / X-Attack-Stage) |
| M02-02..05 attack modules | `modules/web, logic, llm, api` |
| M03-01 state memory | `state.py` |
| M03-03 attack chain | `chain.py` |
| M03-04 rate limit / dedup | `execution.py`, `state.py` |
| M04-01 scope allowlist | `execution.py` |
| M04-02 deterministic proof | `verifier.py`, `oob.py`, `browser.py` |
| M04-03 discard unverified | `modules/base.py`, `exporter.py` |
| M06 reporting | `exporter.py`, `metrics.py` |
| A-03 LLM plans only | `planner.py`, `llm_client.py` |
| A-04 standalone / integrated | `offline_lab.py`, `run.py` |
| E01-01 WAF / rate-limit evasion | `evasion.py` |

---

## Tests

```powershell
python -m pytest -q                  # 71 tests
```

---

## Team

Habiba Mostafa · Jana Ayman · Rowan Amr — Integrated Cybersecurity Capstone
(Fall 2026), Dr. Muhammad Hataba, E-JUST.
