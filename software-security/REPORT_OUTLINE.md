# Software Security (CNC 418) — Report outline

Fill each section. Keep it short and evidence-backed: point to files, the
`findings.json`/`findings.sarif`, and the metrics table. The rubric weights are
in brackets — spend effort accordingly.

## 1. Introduction & scope  [core 30%]
- What the agent is: an AI-assisted, autonomous pen-test agent for a scoped lab.
- Target: OWASP Juice Shop in Docker (localhost + 172.20.0.0/24 only).
- One-line thesis: *the LLM plans, deterministic code proves — so there are no
  hallucinated findings.*

## 2. Architecture  [core 30%]
- The pipeline diagram: plan → attack+verify → chain → export → metrics.
- Short paragraph per layer (execution, state, planner, verifier, modules,
  chain, evasion, exporter, metrics). Reuse the README's architecture section.

## 3. Attack modules & verification  [core 30%]
For each module, give the vulnerability, the payload idea, and **how it is
proven** (this is the key marking point):
- Web — SQLi login bypass (boolean/marker diff), reflected XSS (headless-browser callback).
- Logic — IDOR (two-account compare).
- API — BOLA (two-account compare).
- LLM — prompt injection (canary string).
Include one real example of the evidence string from `findings.json`.

## 4. AI planner & guardrails  [AI + guardrails 20%]
- The LLM is a planner only (A-03): show `planner.py` can reorder but **cannot
  invent a target** (`_apply_llm_order` drops unknown ids).
- The agent runs fully **offline** with no API key (fallback heuristic).
- Guardrails: hard-coded allowlist, rate limit, request budget, audit log,
  secrets never shown to the LLM (`state.summary_for_llm` exposes labels only).
- The anti-hallucination gate (M04-03): unverified candidates are dropped before
  they can become findings.

## 5. Interoperability  [interop 20%]
- The shared contract: `findings.json` matches `shared/schemas/finding.schema.json`
  (validated before export) → consumed by GRC (CNC 419) and Blue (CNC 411) as API-03.
- SARIF 2.1.0 output for standard tooling.
- Exercise headers (API-02) tie our requests to the Blue team's detections.
- Standalone vs integrated mode (A-04).

## 6. Results & metrics  [demo + oral 15%]
- Paste the `metrics.md` table.
- Offline run: 5 findings + 2-step chain, detection rate / precision / FP rate.
- Live run: SQLi verified on the real Juice Shop; requests sent vs blocked by
  the allowlist (proves the safety controls work).
- State clearly: **precision 100%, false positives 0% by construction; recall
  not claimed** (needs a labelled benchmark — future work).

## 7. Limitations & future work
- Live IDOR/BOLA need the two accounts seeded inside the same run.
- No recall benchmark yet.
- Modules cover one instance of each vulnerability class (extensible).

## 8. Repository & how to run  [report + repo 15%]
- Link the repo, the README, and the test count (71 passing).
- gitleaks secret scanning on every PR; `.env` and run artifacts git-ignored.
- Branch-per-feature + PR workflow.

## Appendix
- Full `findings.json` and `findings.sarif` samples.
- SRS coverage table (from the README).
