# Report outline (8-10 page PDF)

Write it in your own words. The bullets are the facts from the code; add screenshots where noted.

## Cover
Project title, CNC 419, full names and IDs of all three members.

## 1. Overview and architecture (1.5 pages)
- Problem: compliance and risk live in spreadsheets that are out of date the day after an attack.
- The diagram from README.md, and the Red-Blue-GRC data flow (API-01, API-03, API-04).

## 2. Tools, models and standards (1 page)
- Python 3.12, FastAPI, PyMuPDF, ONNX Runtime, plain HTML and JavaScript, Docker.
- all-MiniLM-L6-v2 runs locally for search by meaning. Claude is optional and only gives a second opinion or a draft.
- Loaded: ISO/IEC 27001, ISO/IEC 42001, PCI DSS, GDPR, NIST SP 800-53, NIST SP 800-30, Egypt PDPL. Uploaded: NIS2.
- Risk methods: NIST SP 800-30, ISO/IEC 27005, OCTAVE Allegro, CRAMM, MEHARI, EBIOS RM, and our own weights.

## 3. Engineering decisions (3 pages, handout Pillars I-IV)
| Question | Our answer |
|---|---|
| Unseen regulation | PDF to clauses to duties (who, what, deadline, condition) with page numbers. NIS2: 467 clauses, 322 requirements |
| Mapping | compare duties, deadlines, scope and exceptions. Similar words only suggest where to look |
| Policy tiers | policy without numbers, measurable standard, numbered procedure. Content in the wrong tier is refused |
| AI model governance | register of 7 models, 10 questions each. An "ok" names the code that proves it |
| Conflicts | five flagged, both texts shown, a person decides |
| Risk method | formulas and tables in `data/risk_methods.json`, the analyst can change them |
| Threat model | dependencies give the single points of failure, STRIDE threats are compared with Red and Blue evidence |
| Live risk | planned, inherent, residual. R-01: 48, then 61 after Red, then 54 after Blue |
| Budget | exact knapsack over 14 options. 200,000 EGP: spend 195,000, expected loss falls from 1,208,750 to 663,125 per year |
| Recovery | RTO + WRT <= MTD refuses a plan. RPO is checked on its own. Dependencies are compared as well |
| Human approval | `PENDING_CISO_APPROVAL` until an Ed25519 signature. Nobody signs their own request |
| Breach notice | clocks from the clauses: GDPR 72 hours, PDPL 72 hours and then three working days |
| After-action review | times against targets. A signed review changes the standards, which then need a new approval |

Write the two recovery checks out for one asset, with numbers from `python recovery.py`. For example AST-FW-01:
30 + 15 = 45 <= 60 minutes, so the time fits. Data copy 1440 > RPO 60 minutes, so the data rule fails.

## 4. Results (1.5 pages)
- The tables from EVALUATION.md, with the independent result on new laws: 16 of 33 links found, 0 of 20 wrong.
- Say who labelled the data and how often the two of you agreed.

## 5. Screenshots (1.5 pages, the handout asks for each of these)
- Upload of a regulation (Admin).
- Risk register before Red, after Red, after Blue (CISO).
- Budget plan (CISO).
- One conflict, opened (CISO).
- One Red finding and one Blue incident as JSON, and the answer of the API (`/docs`).
- After-action review and draft breach notice (SOC analyst).
- A decision that waits, then signed (CISO).

## 6. Architecture decision records (0.5 page)
1. Rules compare duties, AI only suggests: every result can be explained and repeated.
2. JSON files and vectors in memory instead of PostgreSQL and pgvector: hundreds of clauses, one computer.
3. Exact search instead of a solver library: 14 options give 16,384 combinations.
4. Signatures instead of a login: they prove the approval itself. A login belongs to the bonus part.

## 7. Cost (short)
- Everything runs offline at no cost. The optional Claude calls were never made with the real API, so there is no measured cost.

## 8. Changes from the proposal and limitations (0.5 page)
- Not used: PostgreSQL, pgvector, NetworkX, OR-Tools or PuLP, React.
- The limitations list in README.md.

## 9. Deployment guide and division of work (1 page)
- Docker and Python commands, `.env.example`, API tables from README.md.
- Who did what (write it honestly; each member must be able to explain all the code).

## Check before you hand it in
- [ ] Two members labelled `data/evaluation/mapping_pairs.json` independently, and confirmed `nis2_duties.json` and `search_questions.json`.
- [ ] The ISO 27005, CRAMM and MEHARI tables in `data/risk_methods.json` were compared with the official documents.
- [ ] PCI DSS 7.2.4, 11.3.1, 11.4.3 and 12.1.1 in `data/frameworks/pcidss.json` were compared with the official text.
- [ ] The estimates in `data/risks.json`, `treatments.json` and `continuity.json` make sense to you, and you can defend them.
