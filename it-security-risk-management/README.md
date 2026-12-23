# IT Security and Risk Management (CNC 419): AI GRC and resilience platform

Setup (from this folder):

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
    python serve.py        # API on http://127.0.0.1:8000, documentation on /docs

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
drafts until a person approves them. `python policies.py --draft CTL-02` asks Claude for a new procedure (needs an API key).

`data/ai_models.json` lists the AI models of our three projects and the shop's chatbot. Ten questions are asked about each
one: data, transfer, privileges, prompt injection, tests and so on. An "ok" that rests on our code names the file and the
words that prove it, so it turns into a gap when the code changes. ISO/IEC 42001 clauses without a control use these answers.
