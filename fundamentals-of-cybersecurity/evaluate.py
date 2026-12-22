"""Step 2.6 demo: python evaluate.py  -> confusion matrices, threshold sweep, noisy and drift tests.
Writes out/evaluation.md (tables for the report) and out/evaluation.json
"""
import argparse
import json
from pathlib import Path

from pipeline.evaluate import METHODS, TEST_SEEDS, VALIDATION_SEEDS, run_all

HERE = Path(__file__).resolve().parent
NAMES = {"rules": "Rules only", "ml": "ML only", "hybrid": "Hybrid (rules + ML)",
         "confident": "High confidence only"}


def matrix_table(results):
    lines = ["| Method | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | Attack stages noticed |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for m in METHODS:
        r = results[m]
        lines.append(f"| {NAMES[m]} | {r['tp']} | {r['tn']} | {r['fp']} | {r['fn']} | {r['precision']:.3f} | "
                     f"{r['recall']:.3f} | {r['f1']:.3f} | {r['accuracy']:.3f} | "
                     f"{r['stages_noticed']}/{r['stages_total']} |")
    return "\n".join(lines)


def noisy_table(results):
    lines = ["| Method | False alarms (events) | False positive rate |", "|---|---|---|"]
    lines += [f"| {NAMES[m]} | {results[m]['fp']} | {results[m]['false_positive_rate']:.2%} |" for m in METHODS]
    return "\n".join(lines)


def sweep_table(rows, key, title):
    lines = [f"| {title} | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {r[key]} | {r['tp']} | {r['fp']} | {r['fn']} | {r['precision']:.3f} | {r['recall']:.3f} | "
              f"{r['f1']:.3f} |" for r in rows]
    return "\n".join(lines)


def report(results):
    days = f"{len(TEST_SEEDS)} test days"
    return "\n\n".join([
        f"## 1. Confusion matrix ({days} never used for training or tuning)", matrix_table(results["test"]),
        f"## 2. Noisy but normal ({days} with no attack)", noisy_table(results["noisy_normal"]),
        "## 3. Changed attacks (slower, shorter DNS names, new source; models not retrained)",
        matrix_table(results["drift"]),
        f"## 4. Sensitivity vs false alarms ({len(VALIDATION_SEEDS)} validation days, ML only)",
        sweep_table(results["sweep"]["random_forest"], "rf_threshold", "Random Forest threshold"),
        sweep_table(results["sweep"]["isolation_forest"], "if_percentile", "Isolation Forest percentile"),
    ]) + "\n"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    out = Path(p.parse_args().out)
    results = run_all(out / "eval")
    text = report(results)
    (out / "evaluation.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "evaluation.md").write_text(text, encoding="utf-8")
    print(text)
    print(f"Saved {out / 'evaluation.md'} and {out / 'evaluation.json'}")


if __name__ == "__main__":
    main()
