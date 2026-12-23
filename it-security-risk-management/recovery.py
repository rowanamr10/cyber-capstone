"""Recovery plans, recovery sites and supplier contracts.

  python recovery.py                                          every recovery plan with both rules
  python recovery.py --check AST-WEB-01 --rto 200 --wrt 60 --copy 15   would this plan be allowed?
  python recovery.py --sites                                  the cheapest site that is good enough for each system
  python recovery.py --sites --budget 600000                  the same with a limit
  python recovery.py --sla data/samples/sla_weak.pdf --asset AST-WEB-01   vague or missing terms in a contract
"""
import argparse
import textwrap
from pathlib import Path

from grc.continuity import Continuity, InvalidPlan, check_plan
from grc.registry import Registry
from grc.sla import audit_sla
from grc.threat_model import ThreatModel


def say(text, indent=4):
    print(textwrap.fill(str(text), 110, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2)))


def print_plans(continuity):
    print(f"{'minutes':<12}{'RTO':>5}{'WRT':>5}{'sum':>6}{'MTD':>6}   {'RTO+WRT<=MTD':<14}{'copy':>6}{'RPO':>5}   copy<=RPO")
    rows = continuity.analysis()
    for r in rows:
        print(f"{r['asset_id']:<12}{r['rto']:>5}{r['wrt']:>5}{r['downtime']:>6}{r['mtd']:>6}   {'OK':<14}{r['data_copy']:>6}{r['rpo']:>5}   "
              f"{'OK' if r['rpo_met'] else 'NOT MET: copy the data more often'}")
    print("\nPlans that cannot work together:")
    for r in rows:
        for needed, rto in r["waits_for"].items():
            say(f"{r['asset_id']} should run after {r['rto']} minutes, but it needs {needed}, which runs after {rto}", 2)


def print_sites(result):
    for r in result["systems"]:
        site = r["site"]
        why = "" if r["because_of"] == r["asset_id"] else f" (because {r['because_of']} needs it)"
        print(f"{r['asset_id']:<12}{site['site'] if site else 'NONE':<10}{site['cost_egp'] if site else 0:>9,} EGP   must run within "
              f"{r['must_run_within']} min{why}, lose at most {r['rpo']} min" + ("" if r["covered"] else "   NOT COVERED by the budget"))
    limit = "" if result["budget_egp"] is None else f" of {result['budget_egp']:,}"
    print(f"\nSpent {result['cost_egp']:,}{limit}. All systems would cost {result['cost_for_all_egp']:,}")


def print_sla(result):
    for f in result["flags"]:
        print(f"\nFLAG page {f['page']}: {f['problem']} ({f['words']})")
        say(f['sentence'])
        say(f"why: {f['why']}. Better: {f['better']}")
    print()
    for u in result["uptime"]:
        fits = {None: "", True: ", inside our MTD", False: ", LONGER THAN OUR MTD"}[u["fits_mtd"]]
        print(f"Uptime {u['percent']}% per {u['period']} allows {u['allowed_downtime_minutes']} minutes down{fits}")
    for m in result["missing"]:
        print(f"MISSING: {m['should_have']}")
    print(f"\n{len(result['flags'])} flags, {len(result['missing'])} missing subjects: {result['verdict']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", metavar="ASSET")
    for name in ("--rto", "--wrt", "--copy", "--budget"):
        p.add_argument(name, type=int)
    p.add_argument("--sites", action="store_true")
    p.add_argument("--sla", metavar="FILE")
    p.add_argument("--asset")
    a = p.parse_args()
    main = Continuity(ThreatModel(Registry()))
    for asset in filter(None, (a.check, a.asset)):
        if asset not in main.assets:
            p.error(f"choose one of: {', '.join(main.assets)}")

    if a.check:
        if None in (a.rto, a.wrt, a.copy):
            p.error("--check needs --rto, --wrt and --copy")
        try:
            plan = check_plan(main.assets[a.check], a.rto, a.wrt, a.copy)
        except InvalidPlan as error:
            raise SystemExit(f"REFUSED: {error}")
        print(f"RTO + WRT <= MTD: OK, {plan['downtime']} of {plan['mtd']} minutes, {plan['spare']} to spare")
        print(f"data copy <= RPO: {'OK' if plan['rpo_met'] else 'NOT MET'}, {plan['data_copy']} against {plan['rpo']} minutes")
    elif a.sla:
        if not Path(a.sla).exists():
            p.error(f"no file {a.sla}")
        try:
            print_sla(audit_sla(Path(a.sla).read_bytes(), main.assets.get(a.asset)))
        except ValueError as error:
            raise SystemExit(f"REFUSED: {error}")
    elif a.sites:
        print_sites(main.recommend_sites(a.budget))
    else:
        print_plans(main)
