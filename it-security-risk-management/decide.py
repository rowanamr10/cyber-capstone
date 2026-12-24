"""Decisions that only a person can make, with a signature.

  python decide.py                                                         all decisions
  python decide.py setup u-ciso                                            create a signing key (asks for a new passphrase)
  python decide.py treat R-01 mitigate --by u-owner-shop --reason "..."    the owner decides
  python decide.py accept R-03 --by u-owner-shop --until 2027-06-30 --reason "..."
  python decide.py exception CTL-03 AST-LNX-01 --by u-owner-it --until 2027-03-31 --reason "..."
  python decide.py policy ACCESS --by u-owner-it --reason "..."
  python decide.py review 64156c28 --by u-soc --reason "..."                an after-action review (python incident.py)
  python decide.py approve D-0002 --by u-ciso --reason "..."               also: reject (asks for the passphrase)

accept, exception, policy and review stay locked until the CISO signs. Use a passphrase that you use nowhere else.
"""
import argparse
from getpass import getpass

from grc.workspace import for_cli


def arguments():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="command")
    commands.add_parser("setup").add_argument("user")
    needs = {"treat": ("risk", "strategy"), "accept": ("risk",), "exception": ("control", "asset"), "policy": ("topic",), "review": ("incident",),
             "approve": ("decision",), "reject": ("decision",)}
    for name, positions in needs.items():
        c = commands.add_parser(name)
        for position in positions:
            c.add_argument(position)
        c.add_argument("--by", required=True)
        c.add_argument("--reason", required=True)
        if name in ("accept", "exception"):
            c.add_argument("--until", required=True)
    return p.parse_args()


def show(d):
    what = " ".join(filter(None, (d["kind"], d["target"][:12], d.get("asset"), d.get("strategy"))))
    print(f"{d['decision_id']}  {what:<34} {d['state']:<22} today: {d['today']}")
    print(f"        asked by {d['requested_by']}: {d['reason']}" + (f" (until {d['until']})" if d.get("until") else ""))
    if d.get("signed_by"):
        print(f"        signed by {d['signed_by']} on {d['signed_utc']}: {d['rationale']}")


def run(decisions, a):
    if a.command == "setup":
        passphrase = getpass("New passphrase (nothing is shown while you type): ")
        if getpass("Again: ") != passphrase:
            raise ValueError("the two passphrases are different")
        decisions.signers.register(a.user, passphrase)
        print(f"{a.user} can sign now")
        return
    if a.command == "treat":
        row = decisions.treat(a.risk.upper(), a.strategy, a.by, a.reason)
    elif a.command == "accept":
        row = decisions.accept(a.risk.upper(), a.by, a.reason, a.until)
    elif a.command == "exception":
        row = decisions.exception(a.control.upper(), a.asset.upper(), a.by, a.reason, a.until)
    elif a.command == "policy":
        row = decisions.policy(f"POL-{a.topic.upper()}", a.by, a.reason)
    elif a.command == "review":
        row = decisions.review(a.incident, a.by, a.reason)
    else:
        row = decisions.sign(a.decision.upper(), a.by, getpass(f"Passphrase of {a.by}: "), a.command == "approve", a.reason)
    show(next(d for d in decisions.all() if d["decision_id"] == row["decision_id"]))


if __name__ == "__main__":
    args = arguments()
    w = for_cli()
    all_decisions = w.decisions
    try:
        if args.command:
            run(all_decisions, args)
            w.audit.record("command line", getattr(args, "by", None) or args.user, f"decide {args.command}", "ok")
        else:
            rows = all_decisions.all()
            print("No decisions yet." if not rows else f"{len(rows)} decisions")
            for d in rows:
                show(d)
    except (ValueError, PermissionError) as error:
        w.audit.record("command line", getattr(args, "by", None) or getattr(args, "user", None), f"decide {args.command}", "refused")
        raise SystemExit(f"REFUSED: {error}")
