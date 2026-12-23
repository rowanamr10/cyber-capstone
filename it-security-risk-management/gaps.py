"""Compliance gaps, drift and traceability.

  python gaps.py                              summary of all frameworks
  python gaps.py PCIDSS                       every clause with its status and what is missing
  python gaps.py --nuances                    controls that satisfy one framework but not another
  python gaps.py --drift                      controls that a Red Team attack got past, and the clauses affected
  python gaps.py --trace "GDPR:Art. 32"       clause -> control -> policy -> evidence -> risk
"""
import argparse
import textwrap
from collections import Counter

from grc.compliance import STATUSES, Compliance
from grc.knowledge import load_frameworks
from grc.live import cli_evidence
from grc.mapping import Mapper
from grc.registry import Registry


def say(text, indent=2):
    print(textwrap.fill(str(text), 110, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2)))


def print_summary(compliance):
    print(f"{'':<12}" + "".join(f"{s:>15}" for s in STATUSES) + f"{'clauses':>10}")
    for framework_id in compliance.mapper.frameworks:
        count = Counter(g["status"] for g in compliance.gaps(framework_id))
        note = "" if compliance.assets_for(framework_id) else "   (no asset is marked for it)"
        print(f"{framework_id:<12}" + "".join(f"{count[s]:>15}" for s in STATUSES) + f"{sum(count.values()):>10}{note}")


def print_framework(compliance, framework_id):
    for g in compliance.gaps(framework_id):
        print(f"\n{g['status'].upper():<14} {g['req_id']}  {g['title']}   [{', '.join(g['controls'] or g['ai_models']) or 'no control'}]")
        for m in g["missing"]:
            say(f"missing: {m}", 15)
        if g["failed_controls"]:
            say(f"failed in a Red Team attack: {', '.join(g['failed_controls'])}", 15)
    unclear = compliance.mapper.unclear(framework_id)
    if unclear:
        print(f"\n{len(unclear)} more clauses are left out: a person must first say who has to act")


def print_nuances(compliance):
    for row in compliance.nuances():
        print(f"\n{row['control_id']} {compliance.controls[row['control_id']]['name']}")
        say(f"enough for: {', '.join(r['req_id'] for r in row['enough_for'])}")
        for r in row["not_enough_for"]:
            say(f"not enough for {r['req_id']}: {'; '.join(r['missing'])}")


def print_drift(compliance):
    for row in compliance.drift():
        print(f"\n{row['control_id']} {row['name']}: FAILED")
        for e in row["proof"]:
            say(f"{e['asset']}: {e['what']} ({e['now']}), finding {e['id'][:8]}, {e['time']}")
        say(f"{len(row['clauses'])} clauses relied on it: {', '.join(row['clauses'])}")


def print_trace(compliance, req_id):
    t = compliance.trace(req_id)
    say(f"CLAUSE {t['req_id']}: {t['text']}", 0)
    print(f"  status: {t['status']}")
    for m in t["missing"]:
        say(f"missing: {m}")
    if t["ai_models"]:
        print(f"  AI MODELS checked: {', '.join(t['ai_models'])} (python policies.py --models)")
    elif not t["chain"]:
        print("  MISSING LINK: no control")
    for link in t["chain"]:
        print()
        say(f"CONTROL {link['control_id']} {link['name']}: {link['text']}", 2)
        topic = link["policy"]["policy_id"].removeprefix("POL-")
        say(f"POLICY {link['policy']['policy_id']} {link['policy']['title']} -> STD-{topic} -> SOP-{topic}", 4)
        for e in link["evidence"]:
            say(f"EVIDENCE {e['team']} {e['id'][:8]} {e['asset']}: {e['result']}, {e['what']} ({e['now']})", 4)
        for r in link["risks"]:
            say(f"RISK {r['risk_id']} {r['title']}", 4)
        for m in link["missing_links"]:
            say(f"MISSING LINK: {m}", 4)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("framework", nargs="?")
    p.add_argument("--nuances", action="store_true")
    p.add_argument("--drift", action="store_true")
    p.add_argument("--trace", metavar="CLAUSE")
    a = p.parse_args()

    frameworks = load_frameworks()
    compliance = Compliance(Mapper(frameworks), Registry(), **cli_evidence()[0])
    if a.framework and a.framework not in frameworks:
        p.error(f"choose one of: {', '.join(frameworks)}")
    try:
        if a.trace:
            print_trace(compliance, a.trace)
        elif a.nuances:
            print_nuances(compliance)
        elif a.drift:
            print_drift(compliance)
        elif a.framework:
            print_framework(compliance, a.framework)
        else:
            print_summary(compliance)
    except KeyError as error:
        p.error(error.args[0])
