"""Real-time demo.

  python live.py                          replay a simulated day (all three attacks) as it happens
  python live.py --follow out/lab         watch the live Docker lab
  python live.py --follow out/lab --apply also run the Linux containment commands inside the lab target
"""
import argparse
import json
import shlex
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from pipeline.adapters import default_drivers
from pipeline.evaluate import make_days, train_detector
from pipeline.grc import ASSETS, load_assets
from pipeline.live import LiveResponder, event_time
from pipeline.mock_fortigate import start
from pipeline.normalize import normalize_dir
from pipeline.soar import Soar

HERE = Path(__file__).resolve().parent
TICK_S = 10  # replay: how much log time passes between two looks


def apply_in_lab(action):
    """Run this action's Linux commands inside the lab target. Targets were already validated by SOAR."""
    for op in action["operations"]:
        if op["driver"] != "linux" or op["undo"]:
            continue
        command = shlex.split(op["command"].removeprefix("sudo "))  # no shell: nothing gets expanded
        done = subprocess.run(["docker", "compose", "exec", "-T", "target", *command], cwd=HERE,
                              capture_output=True, text=True)
        print(f"      lab: {op['command']}  -> {'ok' if done.returncode == 0 else done.stderr.strip()}")


def report(clock, new_alerts, new_actions, starts, apply):
    for alert in new_alerts:
        began = starts.get(alert["mitre_technique_id"])
        delay = f"  ({int((clock - began).total_seconds())} s after the stage began)" if began else ""
        print(f"{clock:%H:%M:%S}  ALERT  {alert['mitre_technique_id']:<10}{alert['rule_id']:<16}"
              f"{alert['src_ip'] or alert['host_id']}{delay}")
    for action in new_actions:
        print(f"{clock:%H:%M:%S}    SOAR {action['status'].upper():<17}{action['intent']} {action['target'] or '-'}"
              f"  {action['reason']}")
        if apply and action["status"] == "active":
            apply_in_lab(action)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    p.add_argument("--follow", help="folder with linux_auth.txt written by the live lab")
    p.add_argument("--apply", action="store_true", help="with --follow: run Linux containment in the lab")
    p.add_argument("--delay", type=float, default=0.0, help="replay: seconds to wait between ticks")
    p.add_argument("--seconds", type=int, default=0, help="follow: stop after this long (0 = until Ctrl+C)")
    a = p.parse_args()
    out = Path(a.out)
    print("Training the models ...")
    detector = train_detector(out / "models")
    tiers = {x["asset_id"]: x["criticality_tier"] for x in load_assets(ASSETS)}
    server, url, _ = start()
    clock = [datetime.now(timezone.utc)]  # SOAR uses the log's clock for its rate cap and expiry
    soar = Soar(default_drivers(url), now=lambda: clock[0])
    live = LiveResponder(detector, tiers, soar)

    def save():
        """After every look, so the actions are on disk even when this program is stopped from outside."""
        out.mkdir(exist_ok=True)
        (out / "live_actions.json").write_text(json.dumps(soar.actions, indent=1), encoding="utf-8")

    def look(events, starts):
        clock[0] = event_time(events[-1]).replace(tzinfo=timezone.utc)
        report(clock[0].replace(tzinfo=None), *live.step(events), starts, a.apply)
        save()

    save()
    try:
        if a.follow:
            print(f"Watching {a.follow} (Ctrl+C to stop). Now start the attack.")
            count, began = 0, time.time()
            while not a.seconds or time.time() - began < a.seconds:
                events, _ = normalize_dir(a.follow, ASSETS)
                if len(events) > count:
                    count = len(events)
                    look(events, {})
                time.sleep(2)
        else:
            events, truth = make_days(out / "live", [1])[0]
            starts = {s["mitre"]: datetime.strptime(s["start"], "%Y-%m-%dT%H:%M:%SZ")
                      for run in truth for s in run["stages"]}
            seen, total = 0, len(events)
            first = event_time(events[0])
            while seen < total:  # one tick: everything that arrived in the next TICK_S seconds of log time
                tick = int((event_time(events[seen]) - first).total_seconds()) // TICK_S
                while seen < total and int((event_time(events[seen]) - first).total_seconds()) // TICK_S == tick:
                    seen += 1
                look(events[:seen], starts)
                time.sleep(a.delay)
            print(f"\nReplay finished: {total} events, {len(live.seen)} attack alerts, {len(soar.actions)} actions.")
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.shutdown()
        save()


if __name__ == "__main__":
    main()
