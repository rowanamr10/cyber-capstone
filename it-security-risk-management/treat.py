"""What to do about each risk, and the best use of a budget. All amounts are synthetic, in EGP per year.

  python treat.py                    the best strategy for every risk
  python treat.py R-01               mitigate, transfer, avoid and accept for one risk
  python treat.py --budget 200000    the best combination of safeguards for this budget
"""
import argparse

from grc.compliance import Compliance
from grc.knowledge import load_frameworks
from grc.live import LiveRisk, cli_evidence
from grc.mapping import Mapper
from grc.registry import Registry
from grc.risk import RiskRegister
from grc.treatment import STRATEGIES, Treatment

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("risk", nargs="?", type=str.upper)
    p.add_argument("--budget", type=int)
    a = p.parse_args()

    evidence, source = cli_evidence()
    compliance = Compliance(Mapper(load_frameworks()), Registry(), **evidence)
    treatment = Treatment(LiveRisk(compliance, RiskRegister(list(compliance.risks.values()))))
    if a.risk and a.risk not in treatment.risks:
        p.error(f"choose one of: {', '.join(treatment.risks)}")
    if a.budget is not None and a.budget < 0:
        p.error("the budget cannot be negative")
    print(f"Red and Blue evidence: {source}\n")

    if a.budget is not None:
        r = treatment.optimize(a.budget)
        for o in r["chosen"]:
            print(f"BUY  {o['option_id']}  {o['name']:<56} cost {o['cost_egp']:>8,}  saves {o['worth_egp']:>8,}")
        print(f"\nBudget {r['budget_egp']:,}, spent {r['cost_egp']:,}. Yearly loss {r['loss_before_egp']:,} -> {r['loss_after_egp']:,}. "
              f"Net benefit {r['net_benefit_egp']:,} ({r['return_percent']}% return)")
        print(f"Not chosen: {', '.join(r['not_chosen'])}")
        print("This is a recommendation. The risk owner decides: python decide.py treat ...")
    elif a.risk:
        w = treatment.workbench(a.risk)
        print(f"{w['risk_id']} {w['title']}, residual level {w['level']}")
        print(f"one event costs {w['sle']:,.0f}, {w['aro']} events per year, so {w['ale']:,.0f} per year\n")
        for s in STRATEGIES:
            x = w["strategies"][s]
            print(f"{'->' if s == w['recommended'] else '  '} {s:<9} cost {x['cost_egp']:>8,}  loss after {x['loss_after_egp']:>8,}  "
                  f"net {x['net_benefit_egp']:>9,}   {x['what']}")
        if w["warning"]:
            print(f"\nWARNING: {w['warning']}")
    else:
        for risk_id in treatment.risks:
            w = treatment.workbench(risk_id)
            print(f"{risk_id}  {w['level']:<7} loses {w['ale']:>9,.0f} a year  {w['recommended']:<9}"
                  f"{'(high!) ' if w['warning'] else ''}{', '.join(w['strategies'][w['recommended']]['options'])}")
