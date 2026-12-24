"""After an incident: the notification clock, and the after-action review.

  python incident.py                         all incidents and open notification clocks
  python incident.py review 64156c28         write the after-action review of one incident (first characters of its id)
  python incident.py breach AST-WEB-01 --by u-compliance --what "..." [--aware 2026-12-24T08:00:00Z] [--people 1200] [--low-risk]
  python incident.py draft B-0001            the notice for the authorities, with the facts we have
  python incident.py sent B-0001 "GDPR:Art. 33(1)" --by u-compliance     a person sent this notice

The platform never sends a notice. The CISO signs a review with: python decide.py review 64156c28 --by ... --reason ...
"""
import argparse

from grc.aar import FOLDER
from grc.breach import parse_utc
from grc.registry import ROOT
from grc.workspace import for_cli


def show_clock(breaches, breach):
    print(f"\n{breach['breach_id']}  {breach['asset']}, aware since {breach['aware_utc']}: {breach['what']}")
    if breach["law_to_check"]:
        print("  CHECK THE LAW: personal data, but the registry marks no privacy law. Both clocks run to be safe.")
    for n in breaches.clock(breach):
        print(f"  {n['status']:<10}{n['clause']:<17} to {n['to']:<16}{n['left']}" + (f", deadline {n['deadline_utc']}" if n["deadline_utc"] else ""))


def arguments():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="command")
    commands.add_parser("review").add_argument("incident")
    b = commands.add_parser("breach")
    b.add_argument("asset")
    b.add_argument("--by", required=True)
    b.add_argument("--what", required=True)
    b.add_argument("--aware")
    b.add_argument("--people", type=int)
    b.add_argument("--low-risk", action="store_true")
    commands.add_parser("draft").add_argument("breach")
    s = commands.add_parser("sent")
    s.add_argument("breach")
    s.add_argument("clause")
    s.add_argument("--by", required=True)
    s.add_argument("--at")
    return p.parse_args()


def save(name, text):
    FOLDER.mkdir(parents=True, exist_ok=True)
    (FOLDER / name).write_text(text, encoding="utf-8")
    print(f"{text}\nSaved in {(FOLDER / name).relative_to(ROOT)}")


def run(w, a):
    if a.command == "review":
        incident_id = w.reviews.find(a.incident)["incident_id"]
        save(f"AAR-{incident_id[:8]}.md", w.reviews.markdown(incident_id, w.decisions.review_approvals().get(incident_id)))
    elif a.command == "breach":
        breach = w.breaches.open(a.asset.upper(), a.what, a.by, a.aware, a.people, not a.low_risk)
        show_clock(w.breaches, breach)
        print("\nCall now:")
        for c in w.breaches.call_list(breach["asset"], parse_utc(breach["aware_utc"]), breach["high_risk"]):
            print(f"  before {c['call_before_utc']}  {c['role']:<27}{c['name']:<26}{c['does']}")
    elif a.command == "draft":
        breach = w.breaches.get(a.breach.upper())
        save(f"{breach['breach_id']}-notice.md", w.breaches.draft(breach))
    elif a.command == "sent":
        show_clock(w.breaches, w.breaches.mark_sent(a.breach.upper(), a.clause, a.by, a.at))
    else:
        for i in w.live.incidents:
            r = w.reviews.review(i["incident_id"])
            times = "not detected, found by the Red Team" if r["times"] is None else ", ".join(f"{t['time']} {t['result']}" for t in r["times"])
            print(f"{i['incident_id'][:8]}  {i['target_asset']:<11}{i['mitre_technique_id']:<11}{i['residual_status']:<17}{times}")
        for b in w.breaches.all():
            show_clock(w.breaches, b)


if __name__ == "__main__":
    args = arguments()
    w = for_cli()
    try:
        run(w, args)
        if args.command in ("breach", "sent"):
            w.audit.record("command line", args.by, f"incident {args.command}", "ok")
    except (ValueError, PermissionError) as error:
        raise SystemExit(f"REFUSED: {error}")
