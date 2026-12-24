"""Step 3.10 - after-action reviews from the Blue Team records (SRS M12-04).

Each review compares the times with our targets, shows what happened to the risk, and recommends changes for the standards.
Rules write it, not an AI, so every sentence comes from a record. It is a draft until the CISO signs it. After that its
recommendations appear in the standards of step 3.6, which then need a new approval: this closes the loop.
"""
import hashlib
import json
import uuid
from datetime import timedelta

from grc.breach import parse_utc, to_text
from grc.registry import ROOT

FOLDER = ROOT / "out" / "reviews"
TIMES = {"mttd": "detected", "mttc": "contained", "mttr": "resolved"}
FINISHED = {"mitigated": ("mttd", "mttc", "mttr"), "contained": ("mttd", "mttc")}  # other states: the time is still running


class AfterAction:
    def __init__(self, live, continuity, breaches):
        self.live, self.compliance, self.breaches = live, live.compliance, breaches
        self.assets, self.targets = live.compliance.registry.assets, continuity.data["targets"]

    def find(self, start):
        """An incident by its id or the beginning of it."""
        found = [i for i in self.live.incidents if i["incident_id"].startswith(start.lower())] if len(start) >= 6 else []
        if len(found) != 1:
            raise ValueError(f"{len(found)} incidents start with {start!r}, give at least 6 characters of one id")
        return found[0]

    def _finding(self, incident):
        """The Red finding, when this record is Blue's re-test of one."""
        return next((f for f in self.live.findings
                     if str(uuid.uuid5(uuid.NAMESPACE_URL, f["finding_id"])) == incident["incident_id"]), None)

    def _seen_by_blue(self, finding):
        """Blue raised its own incident for the same attack: same exercise, asset and technique."""
        return any((i["exercise_run_id"], i["target_asset"], i["mitre_technique_id"]) ==
                   (finding["exercise_run_id"], finding["target_asset"], finding["mitre_technique_id"])
                   and not self._finding(i) for i in self.live.incidents)

    def times(self, incident):
        target = self.targets[str(self.assets[incident["target_asset"]]["criticality_tier"])]
        rows = []
        for name in TIMES:
            seconds, done = incident[f"{name}_sec"], name in FINISHED.get(incident["residual_status"], ("mttd",))
            result = "MISSED" if seconds > target[name] else "met" if done else "still running"
            rows.append({"time": name.upper(), "seconds": seconds, "target": target[name], "finished": done, "result": result})
        return rows

    def recommendations(self, incident):
        """[{control_id, change}] A change is a rule for the standard of that control."""
        asset_id, technique, status = incident["target_asset"], incident["mitre_technique_id"], incident["residual_status"]
        tier, finding, rows = self.assets[asset_id]["criticality_tier"], self._finding(incident), []
        if finding:
            covered = asset_id in self.compliance.controls["CTL-05"]["assets"]
            if not self._seen_by_blue(finding):
                rows.append(("CTL-05", f"An alert shall exist for {finding['cwe_id']} attacks on {asset_id}, because the Red Team was not noticed" if covered
                             else f"Monitoring shall also cover {asset_id}, because the Red Team was not noticed there"))
            weaknesses = {finding["cwe_id"], *(s["cwe_id"] for s in finding["chain_steps"])}
            for c in self.compliance.controls.values():
                if asset_id in c["assets"] and weaknesses & set(c.get("fails_on_cwe", [])):
                    first = "The virtual patch is temporary: the" if status in ("mitigated", "contained") else "The"
                    rows.append((c["control_id"], f"{first} weakness {', '.join(sorted(weaknesses & set(c['fails_on_cwe'])))} on {asset_id} "
                                                  "shall be fixed in the code and tested again by the Red Team"))
        else:
            for t in self.times(incident):
                if t["result"] == "MISSED":
                    rows.append(("CTL-05" if t["time"] == "MTTD" else "CTL-16",
                                 f"Attacks like {technique} on tier {tier} systems shall be {TIMES[t['time'].lower()]} within {t['target']} seconds"))
            if status == "pending_approval":
                rows.append(("CTL-16", f"A person who may approve containment on tier {tier} systems shall be reachable at any time"))
            elif status == "contained":
                rows.append(("CTL-16", f"The cause on {asset_id} shall be removed before it is connected again"))
            elif status == "open":
                rows.append(("CTL-16", f"A containment step shall exist for {technique} on {asset_id}"))
        return [{"control_id": c, "change": text} for c, text in rows]

    def review(self, incident_id):
        incident = self.find(incident_id)
        finding, detected = self._finding(incident), parse_utc(incident["timestamp_utc"])
        started = parse_utc(finding["timestamp_utc"]) if finding else detected - timedelta(seconds=incident["mttd_sec"])
        done = FINISHED.get(incident["residual_status"], ())
        if finding:
            timeline = [(started, f"Red Team proved it: {finding['chain_steps'][-1]['description']}"),
                        (detected, f"Blue Team tested it again: {incident['residual_status']}")]
        else:
            timeline = [(started, "The attack started"), (detected, "Blue Team alert")]
            if "mttc" in done:
                timeline.append((detected + timedelta(seconds=incident["mttc_sec"]), f"Contained: {incident['containment_action']}"))
            if "mttr" in done:
                timeline.append((detected + timedelta(seconds=incident["mttr_sec"]), "Resolved"))
        risks = [r for r in self.live.scores().values()
                 if any(incident["incident_id"] in (e["id"], e["about"]) for e in r["evidence"])]
        return {"incident_id": incident["incident_id"], "asset": incident["target_asset"], "technique": incident["mitre_technique_id"],
                "status": incident["residual_status"], "red_finding": finding and finding["finding_id"],
                "timeline": [{"utc": to_text(t), "what": what} for t, what in timeline],
                "times": None if finding else self.times(incident),
                "seen_by_blue": self._seen_by_blue(finding) if finding else True, "evidence": incident["explanation"],
                "risks": [{"risk_id": r["risk_id"], "title": r["title"], **{s: r["stages"][s]["score"] for s in r["stages"]}} for r in risks],
                "recommendations": self.recommendations(incident),
                "personal_data": "personal" in self.assets[incident["target_asset"]]["data"],
                "call_list": self.breaches.call_list(incident["target_asset"], detected)}

    def fingerprint(self, incident_id):
        """What the CISO signs: the record and the recommendations. A new status of the incident needs a new signature."""
        incident = self.find(incident_id)
        return hashlib.sha256(json.dumps([incident, self.recommendations(incident)], sort_keys=True).encode()).hexdigest()

    def lessons(self, incident_ids):
        """control -> [(change, review)] from the signed reviews."""
        found = {}
        for i in incident_ids:
            for r in self.recommendations(self.find(i)):
                found.setdefault(r["control_id"], []).append((r["change"], f"after-action review {i[:8]}"))
        return found

    def markdown(self, incident_id, approval=None):
        r = self.review(incident_id)
        signed = f"SIGNED by {approval['signed_by']} on {approval['signed_utc'][:10]} ({approval['decision_id']})" if approval else "DRAFT, not signed"
        lines = [f"# After-action review {r['incident_id'][:8]}: {r['technique']} on {r['asset']}", "",
                 f"- Status of this review: {signed}", f"- Status of the incident: {r['status'].replace('_', ' ')}", "",
                 "## Timeline (UTC)", "", *[f"- {t['utc']} {t['what']}" for t in r["timeline"]], "", "## Times against our targets", ""]
        if r["times"]:
            lines += ["| Time | Seconds | Target | Result |", "|---|---|---|---|"]
            lines += [f"| {t['time']} | {'' if t['finished'] else 'at least '}{t['seconds']} | {t['target']} | {t['result']} |" for t in r["times"]]
        elif r["seen_by_blue"]:
            lines.append("The Blue Team noticed this attack itself. The times are in the review of that incident.")
        else:
            lines.append("Not detected by the Blue Team sensors, so there are no times to compare. This is the main lesson.")
        lines += ["", "## Evidence", "", r["evidence"], "", "## Risk (score out of 100)", ""]
        lines += [f"- {x['risk_id']} {x['title']}: planned {x['planned']}, inherent {x['inherent']}, residual {x['residual']} now"
                  for x in r["risks"]] or ["- no risk is linked: a person must look at it"]
        lines += ["", "## Recommended changes", ""]
        lines += [f"- {x['control_id']}: {x['change']}" for x in r["recommendations"]] or ["- none, the targets were met and the cause is gone"]
        lines += ["", "## Who had to be called", ""]
        lines += [f"- {c['role']} ({c['name']}) before {c['call_before_utc']}: {c['does']}" for c in r["call_list"]]
        if r["personal_data"]:
            lines += ["", "This system holds personal data. A person must decide if it was a personal data breach: `python incident.py breach`."]
        return "\n".join(lines) + "\n"
