# Evaluation

`python evaluate.py` repeats these measurements on fixed data and writes `out/evaluation.md`. Only the times change between computers.

| Check | Result |
|---|---|
| Clauses of NIS2 that bind an organization, found | 45 of 49, 0 wrong |
| Related pairs of clauses, linked | 60 of 61 |
| Unrelated pairs, wrongly linked | 0 of 15 |
| Exactly the same relation as the label | 57 of 76 |
| Conflicts between laws, found | 4 of 4 |
| Everyday questions answered in the top 5, keywords only | 4 of 8 |
| Everyday questions answered in the top 5, keywords and meaning | 7 of 8 |
| Budgets where the exact search beats the greedy choice (101 tried) | 12, worse in 0 |
| Largest difference | 10,938 EGP per year, at a budget of 40,000 EGP |

| Answer time, 20 requests, one computer, no network | Median ms | Slowest ms |
|---|---|---|
| Dashboard of the CISO | 122 | 191 |
| Live risk register | 6 | 7 |
| Budget plan | 23 | 27 |
| Gaps of one framework | 27 | 30 |
| Map GDPR to PDPL | 410 | 655 |

## The only check on unseen laws

The rules were written while looking at the data above, so those numbers show that nothing broke, not how good the platform is
on a new law. In step 3.4 we tried two laws that it had never seen, DORA and the Cyber Resilience Act, before changing anything:

| Check | Result |
|---|---|
| Related pairs of clauses, linked | 16 of 33 |
| Unrelated pairs, wrongly linked | 0 of 20 |

We then extended the duty list with what was missing (31 of 33), so this test cannot be used again as an independent one.

## What the numbers mean

- **The engine misses more than it invents.** On a new law it can miss half of the links, but it linked no unrelated pair. A missed
  link appears as "no counterpart found" with the closest clauses, so a person sees where to look.
- **The exact relation is weaker than the link.** Most differences are "partial" against "overlapping": the engine and the label
  agree that the clauses are related, and disagree on whether one side adds something.
- **Meaning helps search.** Known miss: "backup data centre if the main one burns down" finds data backup, not the alternate site.
- **Exact against greedy.** Buying the best value for money first is already optimal for most budgets. The exact search is worth it
  for small budgets, and it is fast with 14 options.

## Limits

- The labels are a first draft. Two team members must label the pairs independently and confirm the NIS2 list and the questions.
- 8 questions and 15 unrelated pairs are very small samples.
- Risks, amounts, recovery plans and contracts are synthetic. They show that the method works, not the risk of a real company.
- The optional AI second opinion was never tested with the real API, so it has no number here.
