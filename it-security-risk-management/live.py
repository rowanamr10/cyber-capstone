"""Send evidence to the running GRC server and watch the risk change. Start `python serve.py` in another window first.

  python live.py                                              the risk now: planned, inherent, residual
  python live.py --red ../software-security/out/findings.json send Red findings (JSON or SARIF)
  python live.py --blue data/samples/blue_incidents.json      send Blue incidents from a file
  python live.py --history                                    every change so far
The Blue project sends its own incidents: python export.py --grc http://127.0.0.1:8000
"""
import argparse
import json
from pathlib import Path

import httpx

STAGES = ("planned", "inherent", "residual")


def show(stage):
    return f"{stage['result']} ({stage['score']})"


def print_changes(changes):
    for c in changes:
        for stage in ("inherent", "residual"):
            before, after = c["before"][stage], c["after"][stage]
            if before != after:
                print(f"    {c['risk_id']} {stage:<9} {show(before):>16} -> {show(after):<16} {after['score'] - before['score']:+d}")


def send(client, kind, path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for record in data if isinstance(data, list) else [data]:
        response = client.post(f"/api/v1/{kind}", json=record)
        if response.status_code >= 400:
            print(f"REFUSED: {response.json()['detail']}")
            continue
        answers = response.json()
        for a in answers["results"] if "results" in answers else [answers]:
            print(f"{a['id'][:8]}  {a['status']}" + ("" if a["linked_to_a_risk"] else "   NO RISK LINKED: a person must look at it"))
            print_changes(a["changes"])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--red", metavar="FILE")
    p.add_argument("--blue", metavar="FILE")
    p.add_argument("--history", action="store_true")
    p.add_argument("--method", default="NIST", type=str.upper)
    p.add_argument("--grc", default="http://127.0.0.1:8000")
    a = p.parse_args()
    for path in filter(None, (a.red, a.blue)):
        if not Path(path).exists():
            p.error(f"no file {path}")
    try:
        with httpx.Client(base_url=a.grc, timeout=30, trust_env=False) as client:  # the lab, never through a proxy
            if a.red:
                send(client, "findings", a.red)
            if a.blue:
                send(client, "incidents", a.blue)
            if a.history:
                for h in client.get("/api/v1/risks/history").json():
                    print(f"{h['utc']}  {h['team']:<4} {h['asset']:<11} {h['what']}  [{h['status']}]")
                    print_changes(h["changes"])
            elif not a.red and not a.blue:
                response = client.get("/api/v1/risks/live", params={"method": a.method})
                if response.status_code >= 400:
                    p.error(response.json()["detail"])
                print(f"{'':<6}" + "".join(f"{s:<18}" for s in STAGES) + f"   method {a.method}, our own score in brackets")
                for r in response.json():
                    print(f"{r['risk_id']:<6}" + "".join(f"{show(r['stages'][s]):<18}" for s in STAGES) + f"   {r['title']}")
                    for e in r["evidence"]:
                        print(f"        {e['team']:<5}{e['what']}: {e['now']}")
    except httpx.TransportError as error:
        raise SystemExit(f"No GRC server at {a.grc}: run `python serve.py` in another window first. ({error})")
