# IT Security and Risk Management (CNC 419): AI GRC and resilience platform

Reads any regulation as a PDF and maps it to the standards we already know, keeps a risk register that moves when the Red Team
breaks in and the Blue Team answers, chooses the best safeguards for a budget, checks recovery plans, and runs the breach
clocks. A person signs every important decision.

## Architecture

```
 regulations (PDF)            company data (synthetic)      Red findings (API-03)   Blue incidents (API-04)
        |                              |                             |                       |
 clauses and duties              asset registry                 checks against the shared schemas
        |                        /     |                             |                       |
 search (keywords + meaning)    /      |                             +-----------+-----------+
        |                      /       |                                         |
 cross-framework mapping      /   risk engine (6 methods) <----- live evidence: planned, inherent, residual
 conflicts, gaps, drift <----+         |                                         |
        |                         budget optimizer                    breach clocks, after-action reviews
 policy, standard, procedure      recovery planning                              |
        |                              |                                         |
        +------------------------------+--------------------+--------------------+
                                                            |
                      a person signs (Ed25519)  ->  dashboard and API  ->  asset profiles to Red and Blue (API-01)
```

Data is kept in JSON files: `data/` is the starting point, `out/` is what the platform learns while it runs.
No AI model decides a score, a budget, a recovery check or an approval.

## Prerequisites

- Python 3.12, or Docker Desktop
- Optional: a Claude API key for `--llm` and `--draft` (see `.env.example`). Everything else works without it

## Run with Docker

    docker compose up --build                                   # dashboard and API: http://127.0.0.1:8000/  (Ctrl+C to stop)
    docker compose run --rm grc python -m pytest -q             # the tests
    docker compose run --rm grc python risks.py --compare       # any command from the list below

The container keeps its data in the `out/` folder of this project, the same one that is used without Docker.

## Run with Python

From this folder:

    python -m pip install -r requirements.txt
    python -m pytest -q
    python search.py "who do we tell after a data leak"
    python ingest.py data/samples/nis2.pdf --id NIS2 --name "NIS2 Directive"     # upload an unseen regulation
    python map.py GDPR PDPL                                     # map two frameworks
    python map.py --explain "GDPR:Art. 33(1)" "PDPL:Art. 7(1)"  # why, with evidence
    python map.py --conflicts                                   # obligations that need legal review
    python gaps.py                                              # gaps in every framework
    python gaps.py PCIDSS                                       # clause by clause, with what is missing
    python gaps.py --nuances                                    # enough for one framework, not for another
    python gaps.py --drift                                      # what a Red Team attack broke
    python gaps.py --trace "PCIDSS:6.2.4"                       # clause, control, policy, evidence, risk
    python policies.py                                          # write policy, standard and procedure documents
    python policies.py --models                                 # the AI models we use and their checks
    python risks.py                                             # the risk register, scored with NIST SP 800-30
    python risks.py --compare                                   # six methods and our own weights side by side
    python risks.py --explain R-01                              # every step of every score
    python risks.py --weights financial=3,legal=2               # choose our own weights
    python risks.py --spof                                      # single points of failure
    python risks.py --stride                                    # threat model compared with Red and Blue
    python treat.py                                             # the best strategy for every risk
    python treat.py --budget 200000                             # the best safeguards for a budget
    python decide.py                                            # decisions and signatures (see below)
    python recovery.py                                          # recovery plans: RTO + WRT <= MTD, and RPO on its own
    python recovery.py --sites --budget 600000                  # cold, warm, hot, mirrored or shared site
    python recovery.py --sla data/samples/sla_weak.pdf          # vague or missing terms in a supplier contract
    python incident.py                                          # incidents, breach clocks, after-action reviews
    python live.py                                              # live risk (serve.py must run in another window)
    python serve.py                                             # the dashboard and the API: http://127.0.0.1:8000/ and /docs
    python evaluate.py                                          # measured results, see EVALUATION.md

The first search downloads a small language model (about 80 MB) that runs locally.

All company data in `data/` is synthetic. The texts in `data/frameworks/` are short paraphrases written for this
project, not the official wording of the standards and laws.

`ingest.py` reads English PDFs with real text (not scans) and numbered articles, sections, clauses or rules.
`data/samples/nis2.pdf` is Directive (EU) 2022/2555, (c) European Union, https://eur-lex.europa.eu/eli/dir/2022/2555/oj

## How the mapping works

Each clause is broken into the duties it contains (`data/duties.json`). Duties, deadlines, scope, exceptions and
responsible roles are compared, and the difference gives the relation: equivalent, partially overlapping (one clause
contains the other), overlapping (each adds something) or framework-specific. Similar wording never creates a mapping,
it only suggests where a person should look. Every mapping and conflict stays "needs human review" until a person
confirms or rejects it with a reason. The reviewer's name is typed, not verified by a login.

`python map.py --explain A B --llm` also asks Claude for a second opinion (`pip install anthropic` and an API key).

Accuracy (`python map.py --evaluate`, after uploading NIS2):

| Check | Result |
|---|---|
| Related pairs found, 76 labelled pairs | 60 of 61, none wrongly linked |
| Exactly the same relation as the label | 57 of 76 |
| First run on two laws it had never seen (DORA, Cyber Resilience Act) | 16 of 33 related pairs found, 0 of 20 unrelated pairs linked |

The duty list was written with the first set in view, so only the last row is an independent check. It was later extended
with what it missed there (now 31 of 33). For a new law expect missed links: they appear as "no counterpart found" with
the three closest clauses to check by hand. The labels are a first draft: two team members must label them independently.

## Gaps, drift and traceability

`data/controls.json` says what the demo company does today. `gaps.py` compares it with every clause using the same engine:

- **met / partly met / not met**: what the control descriptions cover. "Met" is about what is written, not proof that it works.
- **drift**: a verified Red Team finding got past a control the clause relies on, on an asset the framework applies to.
- **check by hand**: the engine recognises no duty in the clause, so it does not guess.

`data/samples/red_findings.json` and `blue_incidents.json` are real outputs of our Red and Blue projects from lab runs.
Step 3.8 receives them live. A framework that no asset is marked for (NIS2, NIST SP 800-30) is checked on all assets.

## Policy documents and AI models

`policies.py` writes three documents for each of the 11 topics to `out/policies/`:

| Tier | Reader | Content | Source |
|---|---|---|---|
| 1 Policy | management | why, and what we commit to, without numbers or technology | `data/policies.json` |
| 2 Standard | managers | measurable rules, assets, clauses, and the changes that the gap analysis asks for | generated from controls and gaps |
| 3 Procedure | operators | who, when, numbered steps, record to keep | `data/procedures.json` |

The platform refuses content in the wrong tier, such as a number in a policy or a rule in a procedure. All documents are
drafts until the CISO signs them with `decide.py`. `python policies.py --draft CTL-02` asks Claude for a new procedure (needs an API key).

`data/ai_models.json` lists the AI models of our three projects and the shop's chatbot. Ten questions are asked about each
one: data, transfer, privileges, prompt injection, tests and so on. An "ok" that rests on our code names the file and the
words that prove it, so it turns into a gap when the code changes. ISO/IEC 42001 clauses without a control use these answers.

## Risks and threat model

`data/risks.json` holds our estimates from 1 to 5 for each risk: threat, weakness and impact in five areas.
`data/risk_methods.json` turns them into a score. Every table, weight and limit is there, so an analyst can change it.
No AI is involved in a score. Compare the levels (low, medium, high) of two methods, never their numbers.

| Method | Table compared with a source? |
|---|---|
| NIST SP 800-30 | partly |
| ISO/IEC 27005 (2018, Annex E) | no, from memory |
| OCTAVE Allegro | yes, a secondary source |
| CRAMM | scales yes, table from memory |
| MEHARI (simplified) | scales yes, grid from memory |
| EBIOS RM | scales yes, the method leaves the grid to the organization |

Check the tables marked "from memory" against the official documents before the report cites them. The scores are the risk
with the controls as described. The next section shows how Red and Blue change them.

`risks.py --spof` follows `depends_on` in `data/enterprise.json`: an asset that others need and that has no second instance
is a single point of failure. It also shows assets that may be down longer than something that needs them.

`data/threats.json` has one threat per STRIDE category for each type of asset. A Red finding proves a threat only when the
asset, the STRIDE category and the CWE all match, so the model can also miss one. It misses our attack chain, because it
lists single threats and not combinations.

## Live risk from Red and Blue

    python serve.py --fresh                                             # window 1
    python live.py --red ../software-security/out/findings.json         # window 2: Red findings raise the risk
    cd ../fundamentals-of-cybersecurity
    python export.py --grc http://127.0.0.1:8000                        # Blue incidents and re-tests lower it again
    cd ../it-security-risk-management
    python live.py                                                      # planned, inherent and residual risk

- **planned**: our estimate, the controls work as described.
- **inherent**: raised by proof. A verified finding sets the weakness to 5 when the attack needs no account, victim or special
  condition (from its CVSS vector), otherwise to 4. An attack that Blue saw sets it to 4. The threat goes to 5 only for an
  attack outside our exercises, because our own Red Team is not a real attacker.
- **residual**: lowered by Blue. Blocked by a virtual patch or cleaned up: back to the plan, never below it. Contained: one
  step lower. Open or waiting for approval: no change.

The worst open problem decides, so many small findings never add up to a big one. The numbers are in `grc/live.py` and are our
own choice. A finding affects a risk when it hits one of its assets and gets past one of its controls. If no risk is linked,
the answer says so. Unverified findings, unknown assets and records that break the shared schemas are refused with code 422.

The API has no login: it listens on this computer only. The commands use the evidence that the server
received (`out/live.json`), or our samples while it has received nothing.

## Treatment, budget and signed decisions

`treat.py` compares **mitigate, transfer, avoid and accept** in money: ALE = asset value x share lost x attempts per year x
success rate. It starts from the residual risk, so an open Red finding makes the matching safeguard worth more. `--budget`
solves a knapsack problem. Safeguards on the same risk overlap, so their values cannot be added. We try every combination (at
most 16 options), which gives the best answer and not an approximation. A tool like OR-Tools would only be needed for more.
All amounts, rates and costs in `data/treatments.json` are synthetic. Reputation and safety are not turned into money.

`decide.py` records what people decide. Accepting a risk, an exception to a control and a generated policy are locked in
`PENDING_CISO_APPROVAL` until somebody signs with a passphrase:

    python decide.py setup u-ciso
    python decide.py accept R-03 --by u-owner-shop --until 2027-06-30 --reason "small loss"
    python decide.py approve D-0001 --by u-ciso --reason "agreed until June"

- The CISO may sign everything, the risk owner only an acceptance of a risk that is not high. Nobody signs their own request.
- The signature (Ed25519) covers the whole decision. Editing `out/governance/decisions.json` afterwards shows as TAMPERED.
- An approval stops counting when its date passes, when Red or Blue evidence raises the risk, or when the policy text changes.

There is no login: whoever runs `setup` first owns that key, and a person with access to the files could delete a decision.
A real company would connect this to its sign-in system. A decision does not lower a risk: only evidence does.

## Recovery planning

`recovery.py` checks two separate rules for every asset. **RTO + WRT <= MTD** looks forward from the failure, and a plan that
breaks it is refused, also when it is in `data/continuity.json`. **Data copy <= RPO** looks backward and is reported on its own.
Plans are also compared: a system cannot run before the systems that it needs. `--sites` chooses the cheapest site that is fast
enough for the system and for everything that depends on it. With a budget, the most critical systems come first, always
together with what they need.

`--sla` reads a contract (PDF or text) with rules, not AI. It flags terms without a number or a consequence, compares the
allowed downtime with our MTD and lists missing subjects. A flag means that a lawyer should look. An unusual wording can be missed.

## After an incident

    python incident.py breach AST-WEB-01 --by u-compliance --what "..." --people 1200    # the clock starts
    python incident.py draft B-0001                                                      # a notice to complete and send
    python incident.py sent B-0001 "PDPL:Art. 7(1)" --by u-compliance                    # a person sent it
    python incident.py review 64156c28                                                   # after-action review
    python decide.py review 64156c28 --by u-soc --reason "complete"                      # then the CISO signs with decide.py

- The limits come from the clauses in the knowledge base: 72 hours for the authority (GDPR and PDPL), without undue delay for
  people (GDPR), three working days after telling the Center (PDPL). Friday and Saturday are not working days. Public holidays
  are not known to the platform. All times are UTC. The platform never sends a notice.
- A review compares MTTD, MTTC and MTTR with our targets. For an open incident the time is still running, so it says "at least".
  An attack that only the Red Team saw has no times: that is its main lesson.
- When the CISO signs a review, its recommendations appear in the standards of `policies.py`, and those need a new approval.

Plans, site costs, targets and contracts are synthetic. The compliance officer and a lawyer decide what is a breach.

## Dashboard

`python serve.py`, then open http://127.0.0.1:8000/. The page is plain HTML, CSS and JavaScript in `web/` and uses the same API.

| Workspace | Sees | Does |
|---|---|---|
| CISO and risk owner | live risks, budget, decisions, recovery, compliance, conflicts, breach clocks | asks for and signs decisions, reviews conflicts |
| SOC analyst | incidents with MTTD, MTTC and MTTR, breach clocks | sends incidents, reports a breach, opens after-action reviews |
| Red operator | targets, findings and the Blue Team answer, STRIDE threats | sends findings |
| Admin | action log, frameworks, people, assets, AI models | uploads a regulation |

The numbers refresh every 5 seconds. Every action through the API is one line in `out/governance/audit.jsonl`: time, workspace,
person, action, accepted or refused. Texts and passphrases are never logged. `decide.py` and `incident.py` write to the same log.

Choosing a workspace is not a login: names are given, not proven, and a person with access to the files can edit the log. Only a
signature proves who approved something. A login belongs to the bonus part.

## API

`/docs` on the running server lists every route with its fields. All routes start with `/api/v1`.

| Contract | Direction | Route | Schema |
|---|---|---|---|
| API-01 | GRC -> Red and Blue | `GET /assets/profile` | `shared/schemas/asset_profile.schema.json` |
| API-03 | Red -> GRC | `POST /findings` (JSON or SARIF 2.1.0) | `shared/schemas/finding.schema.json` |
| API-04 | Blue -> GRC | `POST /incidents` | `shared/schemas/incident.schema.json` |

| Subject | Routes |
|---|---|
| Regulations | `GET, POST /frameworks`, `GET /requirements/search`, `/mappings`, `/conflicts`, `POST /reviews` |
| Compliance | `GET /compliance/gaps`, `/compliance/drift`, `/trace`, `/policies/{policy}/{tier}`, `/ai-models` |
| Risk | `GET /risks`, `/risks/live`, `/risks/history`, `/dependencies`, `/threats/{asset}` |
| Treatment | `GET /treatments/{risk}`, `/budget`, `GET, POST /decisions`, `POST /decisions/{id}/signature` |
| Resilience | `GET /recovery`, `POST /recovery/check`, `GET /recovery/sites`, `POST /sla`, `GET, POST /breaches`, `POST /breaches/{id}/sent`, `GET /incidents/{id}/review` |
| Dashboard | `GET /workspaces/{role}` |

A record that breaks a schema gets 422, an unknown name 404, a person without the right role or passphrase 403. The same
finding or incident sent twice is recognised and answered with 200.

## Code map

| File | What it does | SRS |
|---|---|---|
| `grc/registry.py`, `data/enterprise.json` | synthetic company, asset profiles, schema checks | M01-01, M01-02 |
| `grc/live.py` | findings and incidents in, planned, inherent and residual risk out | M01-04, M01-05, M10-03, M10-04 |
| `grc/dashboard.py`, `web/` | four workspaces, action log | M01-06 |
| `grc/knowledge.py`, `grc/search.py`, `grc/embedder.py` | loaded frameworks, search by words and meaning | M08-01 |
| `grc/ingest.py`, `grc/obligations.py` | PDF to clauses, duties, deadlines and page numbers | M08-02 |
| `grc/policies.py` | policy, standard and procedure | M08-03 |
| `grc/ai_models.py` | register of AI models | M08-04 |
| `grc/mapping.py`, `grc/reviews.py`, `grc/llm.py` | mapping with reasons, human review, optional second opinion | M09-01, M09-02 |
| `grc/compliance.py` | gaps, drift, clause to risk | M09-03, M09-04 |
| `grc/conflicts.py` | conflicting obligations | E03-01 |
| `grc/risk.py`, `data/risk_methods.json` | risk methods | M10-01 |
| `grc/threat_model.py` | single points of failure, STRIDE | M10-02 |
| `grc/treatment.py` | four strategies, budget | M11-01, M11-02 |
| `grc/signoff.py` | signed decisions | M11-03 |
| `grc/continuity.py`, `grc/sla.py` | recovery checks, sites, supplier contracts | M12-01, M12-02 |
| `grc/breach.py`, `grc/aar.py` | breach clocks, call list, after-action reviews | M12-03, M12-04 |

## Limitations

- The company, amounts, probabilities, recovery plans and contracts are synthetic.
- The frameworks are short paraphrases of selected clauses, not complete standards. Nothing here is legal advice.
- On a law that it has never seen, the mapping can miss half of the links ([results](EVALUATION.md)). The labels are our own.
- Three risk tables still have to be compared with the official documents (see "Risks and threat model").
- There is no login. Signatures prove an approval, names in the action log do not prove a person.
- Uploads work for English PDFs with real text and numbered clauses.
- The optional AI answers were tested with a stand-in, never with the real API.
