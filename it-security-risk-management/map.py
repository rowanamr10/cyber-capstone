"""Compare frameworks, explain a mapping, find conflicts, record a human decision.

  python map.py GDPR PDPL                                     map every clause of GDPR to PDPL
  python map.py --explain "GDPR:Art. 33(1)" "PDPL:Art. 7(1)"  why, with the evidence (--llm: ask Claude as well)
  python map.py --conflicts                                   obligations that cannot always be met together
  python map.py --confirm "GDPR:Art. 33(1)" "PDPL:Art. 7(1)" --by "Name" --note "reason"      (or --reject)
  python map.py --evaluate                                    compare the engine with the labelled pairs
"""
import argparse
import json
import textwrap
from collections import Counter

from grc.conflicts import find_conflicts
from grc.knowledge import load_frameworks
from grc.mapping import NAMES, Mapper
from grc.registry import ROOT
from grc.reviews import Reviews
from grc.search import build_index


def say(text, indent=2):
    print(textwrap.fill(str(text), 110, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2)))


def print_map(mapper, reviews, source, target):
    rows = mapper.map(source, target)
    for row in rows:
        print(f"\n{row['req_id']}  {row['title']}")
        for m in reviews.apply(row["matches"]):
            print(f"    {NAMES[m['relation']]:<22} {m['b']:<26} {m['status']}")
        if row["framework_specific"]:
            print(f"    Framework-specific: no counterpart found in {target}")
            if row["check_by_hand"]:
                print("    closest in meaning, check by hand: " + ", ".join(c["req_id"] for c in row["check_by_hand"]))
    print(f"\n{len(rows)} clauses of {source}: {sum(not r['framework_specific'] for r in rows)} mapped to {target}, "
          f"{sum(r['framework_specific'] for r in rows)} without a counterpart")
    if mapper.unclear(source):
        print(f"{len(mapper.unclear(source))} more clauses are left out: a person must first say who has to act")


def print_explanation(mapper, reviews, a, b, llm):
    m = reviews.apply([mapper.pair(a, b)])[0]
    for req_id in (a, b):
        print()
        say(f"{req_id}: {mapper.requirement(req_id)['text']}", 0)
    print(f"\nRelation: {NAMES[m['relation']]}   ({m['status']})")
    say(m["reason"])
    for s in m["shared"]:
        say(f'both: {s["duty"]}   ("{s["words_a"]}" / "{s["words_b"]}")')
    for side, extra in ((a, m["only_a"]), (b, m["only_b"])):
        for e in extra:
            say(f"only {side}: {e}")
    if llm:
        from grc.llm import second_opinion
        answer, problem = second_opinion(mapper.requirement(a), mapper.requirement(b))
        verdict = "agrees" if answer and answer["relation"] == m["relation"] else "DISAGREES, please check"
        say(f"Second opinion {verdict}: {answer['relation']}. {answer['reason']}" if answer
            else f"No second opinion: {problem}")


def print_conflicts(mapper, reviews):
    conflicts = reviews.apply(find_conflicts(mapper))
    for n, c in enumerate(conflicts, start=1):
        print(f"\nCONFLICT {n}: {c['rule']}   ({c['status']})")
        for citation in (c["citation_a"], c["citation_b"]):
            say(f"{citation['clause']}: {citation['text']}")
        say(f"Why: {c['reason']}")
        say(f"Question for legal review: {c['question']}")
        if c["exceptions_to_check"]:
            say(f"Exception to check: {', '.join(c['exceptions_to_check'])}")
        for option in c["options"]:
            say(f"Possible way out: {option}")
    print(f"\n{len(conflicts)} conflict alerts. The platform does not decide them: a person must.")


def evaluate(mapper):
    """Engine against data/evaluation/mapping_pairs.json. Returns the counts."""
    pairs = json.loads((ROOT / "data" / "evaluation" / "mapping_pairs.json").read_text(encoding="utf-8"))["pairs"]
    conflicts = {(c["a"], c["b"]) for c in find_conflicts(mapper)}
    score, different = Counter(), []
    for p in pairs:
        if {p["a"].split(":")[0], p["b"].split(":")[0]} - set(mapper.frameworks):
            score["skipped"] += 1  # NIS2 is not uploaded
        elif p["relation"] == "conflicting":
            score["conflicts"] += 1
            score["conflicts found"] += (p["a"], p["b"]) in conflicts
        else:
            relation = mapper.pair(p["a"], p["b"])["relation"]
            linked, should = relation != "none", p["relation"] != "none"
            score["pairs"] += 1
            score["exact"] += relation == p["relation"]
            score["related"] += should
            score["related found"] += linked and should
            score["wrongly linked"] += linked and not should
            if relation != p["relation"]:
                different.append(f"{p['a']} - {p['b']}: label {p['relation']}, engine {relation}")
    return score, different


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("frameworks", nargs="*", metavar="FRAMEWORK")
    p.add_argument("--explain", nargs=2, metavar=("A", "B"))
    p.add_argument("--llm", action="store_true", help="with --explain: ask Claude for a second opinion")
    p.add_argument("--conflicts", action="store_true")
    p.add_argument("--confirm", nargs=2, metavar=("A", "B"))
    p.add_argument("--reject", nargs=2, metavar=("A", "B"))
    p.add_argument("--by", default="", help="reviewer's name")
    p.add_argument("--note", default="")
    p.add_argument("--evaluate", action="store_true")
    a = p.parse_args()

    frameworks = load_frameworks()
    mapper = Mapper(frameworks)
    reviews = Reviews(mapper)
    try:
        if a.explain:
            print_explanation(mapper, reviews, *a.explain, a.llm)
        elif a.conflicts:
            print_conflicts(mapper, reviews)
        elif a.confirm or a.reject:
            review = reviews.decide(*(a.confirm or a.reject), "confirmed" if a.confirm else "rejected", a.by, a.note)
            print(f"Saved: {review['decision']} by {review['by']} at {review['utc']}")
        elif a.evaluate:
            s, different = evaluate(mapper)
            print(f"Related pairs found: {s['related found']} of {s['related']}, wrongly linked: {s['wrongly linked']}")
            print(f"Exactly the same relation: {s['exact']} of {s['pairs']}")
            print(f"Conflicts found: {s['conflicts found']} of {s['conflicts']}")
            if s["skipped"]:
                print(f"Skipped {s['skipped']} pairs: upload NIS2 first (see README)")
            print("\nDifferent from the label:", *different, sep="\n  ")
        elif len(a.frameworks) == 2 and a.frameworks[0] != a.frameworks[1] and set(a.frameworks) <= set(frameworks):
            mapper.index = build_index(frameworks)
            print_map(mapper, reviews, *a.frameworks)
        else:
            p.error(f"give two different frameworks out of: {', '.join(frameworks)}")
    except (KeyError, ValueError) as error:
        p.error(str(error.args[0]))
