"""Step 3.11: measure the platform on fixed data, so the result is the same on every computer (except the times).

  python evaluate.py      prints the tables for the report and writes out/evaluation.md

Uses the labelled files in data/evaluation, the NIS2 law in data/samples and our sample evidence, never your own out/ data.
"""
import json
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

from fastapi.testclient import TestClient

from grc.api import create_app
from grc.ingest import ingest, who_must_act
from grc.knowledge import FRAMEWORKS, load_frameworks, prepare
from grc.mapping import Mapper
from grc.registry import ROOT, Registry
from grc.search import SearchIndex, build_index
from grc.workspace import build
from map import evaluate as evaluate_mapping

LABELS = ROOT / "data" / "evaluation"
BUDGETS = range(0, 1_000_001, 10_000)
REQUESTS = 20
ROUTES = {"Dashboard of the CISO": "workspaces/ciso", "Live risk register": "risks/live", "Budget plan": "budget?egp=200000",
          "Gaps of one framework": "compliance/gaps?framework=PCIDSS", "Map GDPR to PDPL": "mappings?source=GDPR&target=PDPL"}


def labels(name):
    return json.loads((LABELS / name).read_text(encoding="utf-8"))


def answered(index):
    """(questions with a right clause in the top 5, all questions)"""
    questions = labels("search_questions.json")["questions"]
    return sum(bool(set(q["answers"]) & {r["req_id"] for r in index.search(q["question"], top=5)}) for q in questions), len(questions)


def duties(law):
    """Does the platform find the clauses that bind an organization?"""
    right = set(labels("nis2_duties.json")["organization_duties"])
    found = {r["ref"] for r in law["requirements"] if who_must_act(r) == "organization"}
    return {"right": len(found & right), "wrong": len(found - right), "all": len(right)}


def greedy(treatment, budget):
    """What a person could do by hand: always buy the safeguard with the best benefit for its price."""
    losses, chosen, spent = treatment.losses(), [], 0
    while True:
        now, best = sum(treatment.after(chosen, losses).values()), None
        for i, option in treatment.options.items():
            cost = option["cost_egp"]
            if i in chosen or spent + cost > budget:
                continue
            net = now - sum(treatment.after([*chosen, i], losses).values()) - cost
            if net > 0 and (best is None or net / cost > best[0]):
                best = (net / cost, i, cost)
        if best is None:
            return round(sum(losses.values()) - now - spent)
        chosen.append(best[1])
        spent += best[2]


def compare_optimizer(treatment):
    """For every budget: net benefit of our exact search against the greedy choice."""
    gains = [(treatment.optimize(b)["net_benefit_egp"] - greedy(treatment, b), b) for b in BUDGETS]
    gain, budget = max(gains)
    return {"budgets": len(gains), "better": sum(g > 1 for g, _ in gains), "worse": sum(g < -1 for g, _ in gains),
            "largest_gain": gain, "at_budget": budget}


def response_times(client):
    """Median and slowest answer in milliseconds, inside this process (no network)."""
    times = {}
    for name, route in ROUTES.items():
        rows = []
        for _ in range(REQUESTS):
            start = perf_counter()
            client.get("/api/v1/" + route).raise_for_status()
            rows.append((perf_counter() - start) * 1000)
        times[name] = (median(rows), max(rows))
    return times


def run():
    frameworks = load_frameworks(FRAMEWORKS)
    law = prepare(ingest((ROOT / "data" / "samples" / "nis2.pdf").read_bytes(), "NIS2", "NIS2 Directive"))
    index = build_index(frameworks)
    results = {"search": {"keywords only": answered(SearchIndex(frameworks))}, "duties": duties(law)}
    if index.vectors is not None:  # the language model could be downloaded
        results["search"]["keywords and meaning"] = answered(index)
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        mapper, registry = Mapper({**frameworks, "NIS2": law}), Registry()
        results["mapping"], results["different"] = evaluate_mapping(mapper)
        results["optimizer"] = compare_optimizer(build(mapper, registry, folder=folder).treatment)
        app = create_app(registry, frameworks, index, folder, folder / "reviews.json", decisions_folder=folder)
        results["times"] = response_times(TestClient(app))
    return results


def report(r):
    m, d, o = r["mapping"], r["duties"], r["optimizer"]
    rows = [
        ("Clauses of NIS2 that bind an organization, found", f"{d['right']} of {d['all']}, {d['wrong']} wrong"),
        ("Related pairs of clauses, linked", f"{m['related found']} of {m['related']}"),
        ("Unrelated pairs, wrongly linked", f"{m['wrongly linked']} of {m['pairs'] - m['related']}"),
        ("Exactly the same relation as the label", f"{m['exact']} of {m['pairs']}"),
        ("Conflicts between laws, found", f"{m['conflicts found']} of {m['conflicts']}"),
        *((f"Everyday questions answered in the top 5, {name}", f"{right} of {count}") for name, (right, count) in r["search"].items()),
        (f"Budgets where the exact search beats the greedy choice ({o['budgets']} tried)", f"{o['better']}, worse in {o['worse']}"),
        ("Largest difference", f"{o['largest_gain']:,} EGP per year, at a budget of {o['at_budget']:,} EGP"),
    ]
    return "\n".join(["| Check | Result |", "|---|---|", *(f"| {a} | {b} |" for a, b in rows), "",
                      f"| Answer time, {REQUESTS} requests | Median ms | Slowest ms |", "|---|---|---|",
                      *(f"| {n} | {a:.0f} | {b:.0f} |" for n, (a, b) in r["times"].items()), "",
                      "Pairs where the engine and the label differ:", "", *(f"- {x}" for x in r["different"])])


if __name__ == "__main__":
    text = report(run())
    print(text)
    out = ROOT / "out" / "evaluation.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text(text + "\n", encoding="utf-8")
    print(f"\nWritten to {out.relative_to(ROOT)}")
