"""Risk register, dependencies and threat model.

  python risks.py                              the register, scored with NIST SP 800-30
  python risks.py --method OCTAVE              the same with another method
  python risks.py --weights financial=3,legal=2   our own weights
  python risks.py --compare                    all methods side by side
  python risks.py --explain R-01               every step of every method for one risk
  python risks.py --spof                       single points of failure
  python risks.py --stride AST-BOT-01          STRIDE threats of one asset (without an asset: a summary)
"""
import argparse
import textwrap
from collections import Counter

from grc.compliance import Compliance
from grc.knowledge import load_frameworks
from grc.live import cli_evidence
from grc.mapping import Mapper
from grc.registry import Registry
from grc.risk import RiskRegister
from grc.threat_model import STRIDE, ThreatModel


def say(text, indent=2):
    print(textwrap.fill(str(text), 110, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2)))


def print_register(register, method_id):
    m = register.methods[method_id]
    print(f"{m['name']}  ({m['source']})\n")
    for s in register.assess(method_id):
        print(f"{s['level'].upper():<8} {s['risk_id']}  {s['title']:<64} {s['result']}")


def print_comparison(register):
    print(f"{'':<6}" + "".join(f"{m:>10}" for m in register.methods))
    rows = register.compare()
    for r in rows:
        print(f"{r['risk_id']:<6}" + "".join(f"{x:>10}" for x in r["levels"].values()) + ("" if r["agree"] else "   differ"))
    print(f"\nAll methods agree on {sum(r['agree'] for r in rows)} of {len(rows)} risks. Compare the levels, not the numbers.")


def print_steps(register, risk_id):
    r = register.risks[risk_id]
    say(f"{risk_id} {r['title']}", 0)
    say(f"our estimates (1-5): threat {r['threat']}, weakness {r['weakness']}, impact "
        + ", ".join(f"{k} {v}" for k, v in r["impact"].items()))
    for m in register.methods:
        say(f"{m}: {' -> '.join(register.score(risk_id, m)['steps'])}")


def print_spof(model):
    for r in model.single_points_of_failure():
        print(f"\nSINGLE POINT OF FAILURE: {r['asset_id']} {r['name']}")
        say(f"if it fails, these stop: {', '.join(r['stops'])}")
        say(f"assets affected are worth {r['value_egp']:,} EGP")
    print("\nPlans that contradict each other:")
    for r in model.slower_than_needed():
        say(f"{r['asset_id']} may be down {r['mtd_minutes']} minutes, but it needs {r['needs']}, which may be down "
            f"{r['its_mtd_minutes']}")


def print_stride(model, asset_id):
    if asset_id:
        for t in model.stride(asset_id):
            print(f"\n{t['stride']}: {t['status'].upper()}")
            say(f"{t['threat_id']} {t['text']}")
            say(f"controls: {', '.join(t['controls']) or 'none'}   MITRE: {', '.join(t['mitre']) or '-'}")
        return
    print(f"{'':<12}" + "".join(f"{s.split()[0]:>13}" for s in STRIDE))
    short = {"proven by the Red Team": "PROVEN", "seen by the Blue Team": "seen", "no control planned": "NO CONTROL",
             "not tested yet": "-"}
    total = Counter()
    for a in model.assets:
        rows = model.stride(a)
        total.update(t["status"] for t in rows)
        print(f"{a:<12}" + "".join(f"{next((short[t['status']] for t in rows if t['stride'] == s), ''):>13}" for s in STRIDE))
    print("\n" + ", ".join(f"{n} {status}" for status, n in total.items()))
    for f in model.not_predicted():
        say(f"The model did not predict the Red Team finding {f['finding_id'][:8]} on {f['target_asset']}: {f['cwe_id']}, "
            f"{f['stride_category']}" + (", an attack chain" if f["verified_poc"]["verification_method"] == "attack_chain" else ""), 0)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--method", default="NIST", type=str.upper)
    p.add_argument("--weights")
    p.add_argument("--compare", action="store_true")
    p.add_argument("--explain", metavar="RISK")
    p.add_argument("--spof", action="store_true")
    p.add_argument("--stride", nargs="?", const="", metavar="ASSET")
    a = p.parse_args()

    compliance = Compliance(Mapper(load_frameworks()), Registry(), **cli_evidence()[0])
    register = RiskRegister(list(compliance.risks.values()))
    model = ThreatModel(compliance.registry, compliance.findings, compliance.incidents)
    if a.weights:
        try:
            weights = {k.strip(): float(v) for k, v in (pair.split("=") for pair in a.weights.split(","))}
            register, a.method = register.with_weights(weights), "CUSTOM"
        except ValueError as error:
            p.error(f"--weights: {error}")
    if a.method not in register.methods:
        p.error(f"choose one of: {', '.join(register.methods)}")
    if a.stride and a.stride not in model.assets:
        p.error(f"choose one of: {', '.join(model.assets)}")
    if a.explain and a.explain not in register.risks:
        p.error(f"choose one of: {', '.join(register.risks)}")

    if a.explain:
        print_steps(register, a.explain)
    elif a.compare:
        print_comparison(register)
    elif a.spof:
        print_spof(model)
    elif a.stride is not None:
        print_stride(model, a.stride)
    else:
        print_register(register, a.method)
