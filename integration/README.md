# The integrated platform (bonus)

One closed loop: GRC gives the context, Red attacks, Blue detects and contains, GRC updates the risk.
The three projects stay in their own folders and still run alone. This folder connects them.

## Run it

```powershell
python -m pip install -r requirements.txt
python run_loop.py            # stops once and asks for your approval
python run_drill.py           # breaks the parts one by one and checks what survives
python run_round.py           # the live Red-evasion vs Blue-adaptation round
python run_trace.py           # rebuild the one-page trace view for a run (also written by every run)
python run_ops.py             # the same loop with roles, a tamper-evident log, AI cost and quality gates
python run_loop.py --stay     # the same, then keeps the GRC dashboard open on http://127.0.0.1:8000/
python run_dashboard.py       # the platform with all of it: http://127.0.0.1:8080/
python -m pytest -q
```

It needs no Docker and no internet (GRC downloads its small language model the first time, about 80 MB).
Every run writes its own folder in `out/`: the timed log (`journal.jsonl`), every request (`gateway.jsonl`), Red's findings,
Blue's actions and incidents, and the after-action reviews.

## The platform

`python run_dashboard.py` opens one web application. Everything in it reads and changes one register, so an attack that is
proven on one page moves the risk score, the threat model, the compliance status and the budget on the others.
Choose a person of the demo company to sign in. The menu:

| Area | Pages |
|---|---|
| Overview | risk grid, what waits for a person, how the scores moved, latest changes |
| Risk | assets and risks, risk assessment (seven methods), STRIDE threat model, risk history |
| Treatment | four ways to treat a risk, budget optimization, acceptance and approvals with signatures |
| Continuity | business impact, recovery planning, supplier contracts |
| Security testing | exercises (closed loop, evasion round, assurance run), findings, live Docker targets |
| Response | detection, incidents, containment, breach notices, after-action reports |
| Compliance | frameworks and gaps, mappings and conflicts, policies, AI models |
| Assurance | evidence trace, access and log, AI cost and quality gates |

How it is built:

- `loop/dashboard.py` answers the pages. Everything under `/api/v1` is answered by the GRC project itself, the same running
  application that Red and Blue send to.
- `loop/access.py` checks every request: a signed session, the permission table of `loop/rbac.py`, then a line in the
  hash-chained log. A change that is not in the table is refused, and nobody can act in the name of another person.
- `loop/register.py` keeps what people change (new risks, assessments, recovery plans, contracts). The project data in
  `it-security-risk-management/data/` is not touched.
- `web/` holds the pages: plain JavaScript modules, no build step and no download. `ui.js` has the parts that every page uses.

The register is kept in `out/platform/`. `python run_dashboard.py --fresh` starts with an empty one and keeps the old folder.

The live targets need Docker. Juice Shop is attacked with `run.py --live` (needs `python -m playwright install chromium`
once), the Linux server with `live.py --follow out/lab --apply` and the attack script in the attacker container (about 80
seconds). What they prove goes into the register too. The exercises use a small built-in shop and need no Docker.

Limits: the sign-in is a demo without a password (signing a decision does need a passphrase), the company is synthetic, and
the platform listens on this computer only.

## Architecture

```mermaid
flowchart LR
  subgraph Red["Red: software-security"]
    P[Planner] --> A[Attack modules and chain] --> V[Verifier]
  end
  subgraph Blue["Blue: fundamentals-of-cybersecurity"]
    G[Web gateway: log, ban, virtual patches] --> D[Detection and explanation] --> S[SOAR]
    F[Mock FortiGate]
  end
  subgraph GRC["GRC: it-security-risk-management"]
    R[Asset register] --- L[Live risk] --- W[After-action review]
  end
  Shop[(Vulnerable lab shop)]
  H((Person))
  R -- API-01 asset profiles --> P
  R -- API-01 asset profiles --> D
  A -- API-02 tagged requests --> G
  G --> Shop
  V -- API-03 verified findings --> L
  V -- API-03 findings file --> S
  S -- ban --> F -- live ban list --> G
  H -- approves --> S
  S -- virtual patches --> G
  S -- API-04 incidents and re-tests --> L
```

The shop has no port of its own, so nothing can reach it without passing the gateway.

| Address | Who |
|---|---|
| 127.0.0.66 | Red. Blue blocks this address and nobody else |
| 127.0.0.10 | Blue's scanner, protected by the SOAR policy |
| 127.0.0.20 | an ordinary customer, to show that normal use still works |

## The loop

| Step | What happens | Requirement |
|---|---|---|
| 1 | Red and Blue read the same asset profiles from GRC. Red attacks tier 1 first, Blue uses the tier for the severity | M01-02 |
| 2 | Red attacks with its exercise id in every request. Only what a test has proven is sent to GRC, and the risk goes up | M01-03, M01-04 |
| 3 | Blue finds the attack in the gateway log without looking at the exercise id, explains it, and bans the address. Red tries again and is refused | M01-05 |
| 4 | A person approves or refuses the virtual patches | M07-02 |
| 5 | Blue sends every proven attack again. It reports what is blocked and what is still open | M07-04 |
| 5b | (round) Red adapts the technique, Blue learns a new signature live, GRC risk moves, an unverifiable hit is dropped | E01-01, E02-01 |
| 6 | GRC lowers only the risks that were really reduced, and drafts the after-action reviews for signature | M01-05, M12-04 |

Every line in the journal says how far it can be trusted: `api` (data between systems), `rule` (fixed code), `tested` (a test
really ran), `ai` (chosen or written by an LLM), `person` (a human decided).

## Roles, audit, AI cost and quality gates

`python run_ops.py` runs the same loop with the operational layer on top.

- **Sign-in and roles (E04-01).** One sign-in point (a simulation, no password) gives each portal a signed token
  carrying its role: operator, analyst, ciso, auditor. The signature means a token cannot be made up or its role
  changed. One table (`loop/rbac.py` `MAY`) says who may attack, contain, approve a patch, sign, or read the log,
  and the same guard checks every system.
- **Tamper-evident log (E04-01).** Every privileged action is written to an append-only, hash-chained log: each
  line carries the hash of the line before it. `verify()` re-walks the chain, so changing, removing or re-ordering
  any earlier line is detected. `run_ops.py` shows the log is intact and that editing one line breaks it.
- **AI cost (E05-01).** Every model call is metered: tokens, latency and money at a fixed price, per module,
  against a token budget. The run uses a local stand-in provider (no key, no internet) so the briefs are really
  written and metered. `over_budget` flags a module that goes past its budget.
- **Quality gates (E06-01).** Three numbers with stated thresholds decide the release: citation validity (LLM
  briefs that cite only real evidence), PoC precision (findings that are really verified), and XAI completeness
  (incidents whose explanation names both evidence and the action). The LLM fallback and queue are in `loop/briefs.py`.

## Standalone and integrated mode (A-04)

Each project still runs on its own with the mock JSON in `shared/mock/` (standalone), and the bonus runs them
together over HTTP (integrated). GRC can run in its own container:

```powershell
cd ..\it-security-risk-management
docker compose up --build         # GRC on http://127.0.0.1:8000
cd ..\integration
python run_loop.py --grc http://127.0.0.1:8000
```

Then Red and Blue talk to the GRC container over HTTP, exactly as three separate services would.

## The trace view

Every run writes a single page, `trace.html`, in its own `out/` folder (open it in a browser, or rebuild it with
`python run_trace.py`). It links the whole chain in one place: **asset context -> Red exercise -> verified chain
-> Blue alert and explanation -> SOAR action -> residual risk -> after-action review**. Each line keeps its trust
mark, so a proven result (`verified`), an LLM summary (`AI-generated`), a fixed rule (`rule`), a human decision
(`human-approved`) and data passed between systems (`data`) are told apart at a glance. The page shows only what
the systems recorded; it computes nothing new.

## The live evasion round

`python run_round.py` runs one round where Red is told to get past Blue's defence and Blue must adapt live.

1. Blue's SQL-injection virtual patch (VP-SQLI-01) is already on.
2. Red attacks the login and adapts when it is blocked: the original payload, then URL-encoded, then a
   different technique (a string comparison `' OR 'x'='x'--` instead of `1=1`), varying the timing between tries.
   The first two are caught; the technique change is a real gap in that one signature, so it reaches the shop.
3. Blue sees the variant reach the shop with HTTP 200, explains it, **learns** the signature that catches it
   (VP-SQLI-02) and switches it on, then bans Red's address, all in the same round.
4. Red tries the winning variant again and is blocked now.
5. GRC's residual risk moves during the round: R-01 48 -> 61 when the bypass is proven, back to 48 once Blue
   has learned the patch and contained the source.
6. The same adaptation is run against a repaired login. It answers HTTP 200 but returns no session, so the
   verifier refuses it: an apparent exploit that cannot be verified is never reported.

The honesty rule still holds: Red believes a login bypass only when it gets a real session token, never because
the gateway answered 200.

## When something fails

`python run_drill.py` really stops GRC, the firewall and the LLM during an exercise, and sends wrong, repeated and late messages.

| Failure | What the platform does |
|---|---|
| GRC is down, profiles are needed | the last saved profiles are used and marked with their time. Blue then asks a person before it isolates a host or disables an account, because the tiers may be old. Without saved profiles Red refuses to start |
| GRC is down, results must be sent | they wait in a file on disk and are sent in order later, also after a restart |
| The answer of GRC is lost | the message is sent again, GRC recognises the id and changes nothing |
| Messages arrive twice or in the wrong order | the risk is calculated from all the evidence each time, so the result is the same. An older status never replaces a newer one |
| A message is wrong (cut JSON, missing field, not verified, unknown asset, time not UTC or in the future) | HTTP 422. The sender puts it aside with the reason and goes on with the next one |
| The firewall does not answer | the action is `failed`, never "contained", and can be tried again |
| The LLM does not answer | a fixed template writes the summary at once, the question waits and can be asked again |
| The LLM invents evidence | its answer is refused, the template stays |

The messages, ids and status changes are described in [CONTRACTS.md](CONTRACTS.md).

## Files

| File | Content |
|---|---|
| `run_loop.py` | the command |
| `loop/scenario.py` | the six steps |
| `loop/shop.py` | the vulnerable shop (real SQLite, really injectable) |
| `loop/gateway.py` | Blue's gateway: log, bans, virtual patches |
| `loop/red.py`, `loop/blue.py` | connect the existing Red and Blue code |
| `loop/journal.py` | the timed log |
| `run_drill.py`, `loop/drill.py` | the failure drill |
| `loop/link.py` | saved profiles and the message queue |
| `run_round.py`, `loop/round.py`, `loop/evade.py` | the live evasion round |
| `run_trace.py`, `loop/trace.py` | the one-page trace view |
| `run_ops.py`, `loop/ops.py` | roles, audit, AI cost and quality gates |
| `loop/rbac.py` | sign-in, the permission table and the tamper-evident log |
| `loop/finops.py`, `loop/gates.py` | AI cost and budget, and the quality gates |
| `run_dashboard.py`, `loop/dashboard.py`, `loop/access.py`, `loop/register.py`, `web/` | the platform |
| `loop/lab.py` | starts the Docker lab and the live attacks |
| `loop/briefs.py`, `loop/fake_llm.py` | LLM summaries with a fallback, and a stand-in for the provider |

## Limits

- The FortiGate is our mock and the shop is our own small target. The chatbot copies the behaviour of a naive model, it is not an LLM.
- The steps run one after the other so that they can be followed. Blue reads the log after Red has finished, so the detection time
  in this run says nothing about a real company.
- In the drill the LLM provider is a stand-in that is slow or wrong on purpose. The code that calls it is the real one.
- The queue is one file per system. A real company would use a message broker.
- Blue notices the SQL injection and the prompt injection. It does not notice the IDOR and BOLA requests, because they look like
  normal ones. GRC therefore keeps those risks high until the code is fixed.
- Everything runs in one Python process on one computer, but the systems only exchange data over HTTP, and Red's findings file.
