# The integrated platform (bonus)

One closed loop: GRC gives the context, Red attacks, Blue detects and contains, GRC updates the risk.
The three projects stay in their own folders and still run alone. This folder connects them.

## Run it

```powershell
python -m pip install -r requirements.txt
python run_loop.py            # stops once and asks for your approval
python run_loop.py --stay     # the same, then keeps the GRC dashboard open on http://127.0.0.1:8000/
python -m pytest -q
```

It needs no Docker and no internet (GRC downloads its small language model the first time, about 80 MB).
Every run writes its own folder in `out/`: the timed log (`journal.jsonl`), every request (`gateway.jsonl`), Red's findings,
Blue's actions and incidents, and the after-action reviews.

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
| 6 | GRC lowers only the risks that were really reduced, and drafts the after-action reviews for signature | M01-05, M12-04 |

Every line in the journal says how far it can be trusted: `api` (data between systems), `rule` (fixed code), `tested` (a test
really ran), `ai` (chosen or written by an LLM), `person` (a human decided).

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

## Limits

- The FortiGate is our mock and the shop is our own small target. The chatbot copies the behaviour of a naive model, it is not an LLM.
- The steps run one after the other so that they can be followed. Blue reads the log after Red has finished, so the detection time
  in this run says nothing about a real company.
- Blue notices the SQL injection and the prompt injection. It does not notice the IDOR and BOLA requests, because they look like
  normal ones. GRC therefore keeps those risks high until the code is fixed.
- Everything runs in one Python process on one computer, but the systems only exchange data over HTTP, and Red's findings file.
