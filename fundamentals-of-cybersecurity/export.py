"""Step 2.9 demo (run triage.py and respond.py first; run the Red agent for findings.json).

  python export.py                                   re-test Red PoCs and send incidents to GRC
  python export.py --resolve AST-LNX-01 --by rowan   mark that asset's incidents resolved, then send
  python export.py --grc http://127.0.0.1:8000       use a running GRC instead of the built-in mock
Writes out/incidents_api04.json and out/virtual_patches.json
"""
import argparse
import json
from pathlib import Path

from pipeline import grc, mock_grc, waf

HERE = Path(__file__).resolve().parent
RED_FINDINGS = HERE.parent / "software-security" / "out" / "findings.json"


def read(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=HERE / "out")
    p.add_argument("--findings", default=RED_FINDINGS, help="API-03 findings from the Red Team")
    p.add_argument("--grc", help="GRC base URL (default: a built-in mock)")
    p.add_argument("--resolve", metavar="ASSET_ID")
    p.add_argument("--by", default="analyst")
    a = p.parse_args()
    out = Path(a.out)
    if not (out / "incidents.jsonl").exists() or not (out / "soar_actions.json").exists():
        raise SystemExit("Run `python triage.py` and `python respond.py` first.")
    incidents = [json.loads(line) for line in (out / "incidents.jsonl").read_text(encoding="utf-8").splitlines()]
    if any("detected_utc" not in i for i in incidents):
        raise SystemExit("out/incidents.jsonl is from an older version: run `python triage.py` again.")
    confirmed = [i for i in incidents if i["confidence"] == "high"]
    actions = read(out / "soar_actions.json", [])
    resolved = read(out / "resolved.json", {})

    if a.resolve:
        targets = [i for i in confirmed if i["target_asset"] == a.resolve]
        if not targets:
            raise SystemExit(f"no confirmed incident on {a.resolve}")
        waiting = [x["id"] for i in targets for x in grc.actions_of(i["incident_id"], actions)
                   if x["status"] == "pending_approval"]
        if waiting:
            raise SystemExit(f"approve or reject {', '.join(waiting)} first (python respond.py --approve ...)")
        for incident in targets:
            resolved[incident["incident_id"]] = {"at": grc.now_text(), "by": a.by}
        (out / "resolved.json").write_text(json.dumps(resolved, indent=1), encoding="utf-8")

    records = [grc.incident_record(i, actions, resolved.get(i["incident_id"], {}).get("at")) for i in confirmed]
    print("Incidents:")
    for r in records:
        print(f"  {r['target_asset']:<11}{r['mitre_technique_id']:<10}MTTD {r['mttd_sec']:>4}s  MTTC "
              f"{r['mttc_sec']:>4}s  MTTR {r['mttr_sec']:>4}s  {r['containment_action']:<22}{r['residual_status']}")

    findings = read(Path(a.findings), None)
    if findings is None:
        print(f"\nNo Red findings at {a.findings}: run `python run.py` in software-security first.")
    else:
        results = waf.retest(findings)
        (out / "virtual_patches.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
        records += [grc.finding_record(r) for r in results]
        print("\nRed PoCs against virtual patches:")
        for r in results:
            print(f"  {r['target_asset']:<11}{r['cwe_id']:<10}{r['result'].upper():<13}{r['note']}")

    (out / "incidents_api04.json").write_text(json.dumps(records, indent=1), encoding="utf-8")
    server = None
    url = a.grc
    if not url:
        server, url, _ = mock_grc.start()
    new, duplicates, errors = grc.send(records, url)
    if server:
        server.shutdown()
    print(f"\nGRC ({'mock' if server else url}) accepted {new} new, {duplicates} updated, {len(errors)} failed")
    for error in errors:
        print(f"  {error}")


if __name__ == "__main__":
    main()
