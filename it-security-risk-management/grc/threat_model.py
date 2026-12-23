"""Step 3.7 - dependencies, single points of failure and STRIDE threats (SRS M10-02).

Dependencies come from the company registry. An asset is a single point of failure when something else needs it and only
one instance exists. STRIDE threats come from data/threats.json by type of asset, and are compared with what the Red Team
proved and the Blue Team saw: a threat model that nobody tests is only a list.
"""
import json

from grc.registry import ROOT

STRIDE = ("Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege")


class ThreatModel:
    def __init__(self, registry, findings=(), incidents=(), threats=None):
        self.assets, self.findings, self.incidents = registry.assets, findings, incidents
        path = ROOT / "data" / "threats.json"
        self.threats = threats if threats is not None else json.loads(path.read_text(encoding="utf-8"))["threats"]
        problems = [f"{t['threat_id']}: unknown STRIDE category {t['stride']}" for t in self.threats if t["stride"] not in STRIDE]
        known = {t["asset_type"] for t in self.threats}
        problems += [f"{a}: no threats for the type {x['type']}" for a, x in self.assets.items() if x["type"] not in known]
        if problems:
            raise ValueError("Bad threat model:\n  " + "\n  ".join(problems))

    # ---- dependencies ----

    def needs(self, asset_id):
        """Everything this asset cannot work without, directly or through another asset."""
        found, todo = [], list(self.assets[asset_id]["depends_on"])
        while todo:
            a = todo.pop(0)
            if a not in found and a != asset_id:
                found.append(a)
                todo += self.assets[a]["depends_on"]
        return found

    def stops(self, asset_id):
        """Everything that stops working when this asset fails."""
        return [a for a in self.assets if asset_id in self.needs(a)]

    def single_points_of_failure(self):
        """Most damage first. A second instance only helps against the failure of one machine, not against an attack."""
        rows = []
        for asset_id, asset in self.assets.items():
            stops = self.stops(asset_id)
            if stops and asset.get("instances", 1) < 2:
                rows.append({"asset_id": asset_id, "name": asset["name"], "stops": stops,
                             "value_egp": sum(self.assets[a]["value_egp"] for a in [asset_id, *stops])})
        return sorted(rows, key=lambda r: (-len(r["stops"]), -r["value_egp"]))

    def slower_than_needed(self):
        """An asset may be down longer than something that needs it: the plan contradicts itself."""
        rows = []
        for asset_id, asset in self.assets.items():
            for needed in self.needs(asset_id):
                theirs = self.assets[needed]["mtd_minutes"]
                if theirs > asset["mtd_minutes"]:
                    rows.append({"asset_id": asset_id, "mtd_minutes": asset["mtd_minutes"], "needs": needed,
                                 "its_mtd_minutes": theirs})
        return rows

    # ---- STRIDE ----

    def stride(self, asset_id):
        """The threats of one asset. status: proven by Red, seen by Blue, no control, or not tested."""
        rows = []
        for t in self.threats:
            if t["asset_type"] != self.assets[asset_id]["type"]:
                continue
            proof = [f["finding_id"] for f in self.findings if f["target_asset"] == asset_id
                     and f["stride_category"] == t["stride"] and f["cwe_id"] in t["cwe"]]
            seen = [i["incident_id"] for i in self.incidents
                    if i["target_asset"] == asset_id and i["mitre_technique_id"] in t["mitre"] and not self._is_retest(i)]
            status = ("proven by the Red Team" if proof else "seen by the Blue Team" if seen
                      else "no control planned" if not t["controls"] else "not tested yet")
            rows.append({**t, "asset_id": asset_id, "status": status, "evidence": proof + seen})
        return rows

    def _is_retest(self, incident):
        """The Blue record of a virtual patch test names the Red finding. It is not an attack that was detected."""
        return any(f["finding_id"] in incident["explanation"] for f in self.findings)

    def not_predicted(self):
        """Red findings that match no threat of that asset: the model has a hole."""
        found = {e for a in self.assets for t in self.stride(a) for e in t["evidence"]}
        return [f for f in self.findings if f["finding_id"] not in found]
