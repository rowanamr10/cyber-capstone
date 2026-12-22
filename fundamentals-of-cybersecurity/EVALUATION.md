# Detection evaluation (SRS M06-05)

Reproduce with `python evaluate.py` (tables are also written to `out/evaluation.md`).

- Unit: one event. Positive = the event belongs to an attack in the ground truth.
- Train days (seeds 101-105), validation days (151-153, thresholds) and test days (201-205, results) are separate.
- The data is **simulated** by `pipeline/simulate.py`. Test days use the same attack behaviour as training,
  so section 1 is optimistic; section 3 is the harder and more honest measure.

## 1. Confusion matrix on test days

| Method | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | Stages noticed |
|---|---|---|---|---|---|---|---|---|---|
| Rules only | 285 | 2992 | 0 | 460 | 1.000 | 0.383 | 0.553 | 0.877 | 30/35 |
| ML only | 725 | 2955 | 37 | 20 | 0.951 | 0.973 | 0.962 | 0.985 | 30/35 |
| Hybrid | 735 | 2955 | 37 | 10 | 0.952 | 0.987 | 0.969 | 0.987 | 35/35 |
| High confidence only | 735 | 2988 | 4 | 10 | 0.995 | 0.987 | 0.991 | 0.996 | 35/35 |

- Rules never raised a false alarm but have no rule for DNS tunnelling, and flag only the key events of an attack.
- ML finds DNS tunnelling but misses single-event steps (sudo escalation). The two cover each other.

## 2. Noisy but normal (no attack)

Rules 0 false alarms, ML/hybrid 34 events (1.1%), high confidence only 4 events (0.13%).

## 3. Changed attacks (concept drift, E02-01)

Same attacks, slower, shorter DNS names, new source address. Nothing retrained.

| Method | Precision | Recall | F1 | Stages noticed |
|---|---|---|---|---|
| Rules only | 1.000 | 0.020 | 0.039 | 15/35 |
| ML only | 0.948 | 0.921 | 0.934 | 20/35 |
| Hybrid | 0.948 | 0.934 | 0.941 | 30/35 |
| High confidence only | 0.990 | 0.537 | 0.696 | 25/35 |

- **Fails safely:** high-confidence recall drops from 0.99 to 0.54, so much less would be contained
  automatically and more goes to a human. High-confidence precision stays 0.99.
- **Blind spot:** slow Kerberoasting (one RC4 ticket every 90 s) is missed on all 5 days by every method.
  The rule needs 3 RC4 tickets in 60 s. The Random Forest learned Kerberoasting together with the password
  spray that always came just before it in training, so the same ticket scores 1.00 after a spray and about
  0.02 on its own.
- **Next improvement** (not applied, so this stays an honest test): a longer window for RC4 tickets, and
  training days where Kerberoasting happens without a spray first.

## 4. Sensitivity vs false alarms (validation days)

| Random Forest threshold | 0.1 | 0.3 | 0.5 | 0.7 | 0.8 | 0.9 |
|---|---|---|---|---|---|---|
| False positives | 92 | 26 | 5 | 3 | 3 | 1 |
| False negatives | 3 | 6 | 13 | 16 | 18 | 21 |
| F1 | 0.903 | 0.965 | 0.980 | 0.978 | 0.976 | 0.975 |

- **0.5** has the best F1, so it is the alert threshold. **0.8** is the "high confidence" threshold used
  before any automatic action: fewer false alarms in exchange for a few more misses.
- Isolation Forest percentile 0.5 adds 4 low-confidence reviews and no extra hits on known attacks.
  It is kept because it is the part that notices attacks the Random Forest never saw
  (`python ml_detect.py --hide network`).
