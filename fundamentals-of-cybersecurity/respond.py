"""Step 2.8 demo (run `python triage.py` first).

  python respond.py                         plan actions for out/incidents.jsonl and run the safe ones
  python respond.py --dry-run               show what would happen, send nothing
  python respond.py --approve A2 --by rowan (also --reject, --rollback)
  python respond.py --expire                undo temporary actions whose time is over
  python respond.py --request block_ip 10.10.0.5   ask for one action by hand (same safety rules apply)
A plain run starts a new plan; the other options work on the saved one (out/soar_actions.json).
"""
import argparse
import json
from pathlib import Path

from pipeline import mock_fortigate
from pipeline.adapters import default_drivers
from pipeline.grc import ASSETS, load_assets
from pipeline.soar import Soar

HERE = Path(__file__).resolve().parent
KINDS = {"block_ip": "ip", "isolate_host": "asset", "disable_account": "account"}


def show(action, commands=True):
    where = f" on {action['asset']}" if action["kind"] == "account" and action.get("asset") else ""
    by = action.get("approved_by")
    note = action["reason"] or ("automatic" if by == "auto" else f"approved by {by}" if by else "")
    print(f"  {action['id']:<4}{action['status'].upper():<18}{action['intent']} {action['target'] or '-'}{where}"
          f"  {f'({note})' if note else ''}")
    if action["status"] == "pending_approval" and action.get("why"):
        print(f"        why: {action['why'][0][:170]}")
        print(f"        evidence: {', '.join(action['evidence'])}")
    if commands and action["status"] in ("active", "dry_run", "rolled_back", "expired"):
        undo = action["status"] in ("rolled_back", "expired")
        for op in action["operations"]:
            if op["undo"] == undo:
                print(f"        {op['driver']:<10}{'sent    ' if op['sent'] else 'recorded'}  {op['command']}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--approve")
    p.add_argument("--reject")
    p.add_argument("--rollback")
    p.add_argument("--expire", action="store_true")
    p.add_argument("--request", nargs=2, metavar=("INTENT", "TARGET"))
    p.add_argument("--asset", default="AST-LNX-01", help="host of the account, for --request disable_account")
    p.add_argument("--assets", default=ASSETS, help="GRC asset profiles: a file or a GRC URL (API-01)")
    p.add_argument("--by", default="analyst", help="who approves / rejects / rolls back")
    a = p.parse_args()
    out = Path(a.out)
    state = out / "soar_actions.json"
    changing = a.approve or a.reject or a.rollback or a.expire or a.request
    incidents_file = out / "incidents.jsonl"
    if not (state if changing else incidents_file).exists():
        raise SystemExit("Run `python triage.py` and then `python respond.py` first.")

    server, url, banned = mock_fortigate.start()
    actions = json.loads(state.read_text(encoding="utf-8")) if changing else []
    soar = Soar(default_drivers(url), assets=load_assets(a.assets), actions=actions, dry_run=a.dry_run)
    try:
        if a.approve:
            show(soar.approve(a.approve, a.by))
        elif a.reject:
            show(soar.reject(a.reject, a.by))
        elif a.rollback:
            show(soar.rollback(a.rollback, a.by))
        elif a.expire:
            done = soar.expire()
            print(f"{len(done)} action(s) expired")
            for action in done:
                show(action)
        elif a.request:
            intent, target = a.request
            if intent not in KINDS:
                raise SystemExit(f"INTENT must be one of: {', '.join(KINDS)}")
            kind = "ip" if intent == "isolate_host" and target.count(".") == 3 else KINDS[intent]
            show(soar.request(intent, target, kind, {"asset": a.asset}))
        else:
            incidents = [json.loads(line) for line in incidents_file.read_text(encoding="utf-8").splitlines()]
            if any("stages" not in i for i in incidents):
                raise SystemExit("out/incidents.jsonl is from an older version: run `python triage.py` again.")
            soar.respond(incidents)
            print("SOAR actions:")
            for action in soar.actions:
                show(action)
            waiting = [x["id"] for x in soar.actions if x["status"] == "pending_approval"]
            if waiting:
                print(f"\nWaiting for you: {', '.join(waiting)}   e.g. python respond.py --approve {waiting[0]} --by rowan")
    except ValueError as error:
        raise SystemExit(str(error))
    finally:
        server.shutdown()
    if not a.dry_run:  # a dry run changes nothing
        if not changing:
            (out / "resolved.json").unlink(missing_ok=True)  # a new plan: nothing is resolved yet
        state.write_text(json.dumps(soar.actions, indent=1), encoding="utf-8")
    if banned:
        print(f"\nMock FortiGate now has banned: {', '.join(sorted(banned))}")


if __name__ == "__main__":
    main()
