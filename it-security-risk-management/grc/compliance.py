"""Step 3.5 - compliance gaps and drift (SRS M09-03) and end-to-end traceability (M09-04).

    clause -> control -> policy -> Red/Blue evidence -> risk

A control description is compared with each clause by the same engine as in step 3.4. The answer for a clause is:

    met             the controls describe everything the engine sees in the clause
    partly met      a control exists, but something is missing: a stricter deadline, a detail, an asset
    not met         no control has the duty
    drift           met or partly met on paper, but a verified Red Team attack got past one of its controls
    check by hand   the engine recognises no duty in the clause

"Met" is about what the company says it does. Only the evidence shows whether it works.
"""
import json
import re

from grc.ai_models import ModelRegister
from grc.mapping import DUTIES, find_duties, time_limits
from grc.obligations import parse_obligations
from grc.registry import ROOT, schema_problems

STATUSES = ("met", "partly met", "not met", "drift", "check by hand")
LABELS = {d["id"]: d["label"] for d in DUTIES}
CORE = {d["id"] for d in DUTIES if not d.get("detail")}
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SAMPLES = ROOT / "data" / "samples"


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def framework_key(label):
    """"ISO/IEC 27001" in the asset list and "ISO27001" in the knowledge base are the same framework."""
    return re.sub(r"IEC|EGYPT|SP|[^A-Z0-9]", "", label.upper())


class Compliance:
    def __init__(self, mapper, registry, controls=None, policies=None, risks=None, findings=None, incidents=None,
                 models=None):
        """findings, incidents: API-03 and API-04 records. Default: samples from our Red and Blue Team runs."""
        data = ROOT / "data"
        self.mapper, self.registry = mapper, registry
        controls = controls if controls is not None else _read(data / "controls.json")["controls"]
        policies = policies if policies is not None else _read(data / "policies.json")["policies"]
        risks = risks if risks is not None else _read(data / "risks.json")["risks"]
        self.controls = {c["control_id"]: dict(c) for c in controls}
        self.policies = {p["policy_id"]: p for p in policies}
        self.risks = {r["risk_id"]: r for r in risks}
        self.findings = findings if findings is not None else _read(SAMPLES / "red_findings.json")
        self.incidents = incidents if incidents is not None else _read(SAMPLES / "blue_incidents.json")
        for c in self.controls.values():
            c["assets"] = list(registry.assets) if c["assets"] == "all" else c["assets"]
            c["title"], c["obligations"] = c["name"], parse_obligations(c["text"])
            c["duties"], c["limits"] = find_duties(c), time_limits(c)
        self.models = models or ModelRegister(registry.people, self.findings)
        problems = self._check()
        if problems:
            raise ValueError("Bad compliance data:\n  " + "\n  ".join(problems))

    def _check(self):
        problems = [f"{f.get('finding_id')}: {p}" for f in self.findings for p in schema_problems(f, "finding.schema.json")]
        problems += [f"{i.get('incident_id')}: {p}" for i in self.incidents
                     for p in schema_problems(i, "incident.schema.json")]
        clauses = {r["req_id"] for f in self.mapper.frameworks.values() for r in f["requirements"]}
        for c in self.controls.values():
            problems += [f"{c['control_id']}: unknown asset {a}" for a in [*c["assets"], *c.get("not_applicable", {})]
                         if a not in self.registry.assets]
            problems += [f"{c['control_id']}: also_meets names an unknown clause {r}" for r in c.get("also_meets", [])
                         if r not in clauses]
            if c["policy"] not in self.policies:
                problems.append(f"{c['control_id']}: unknown policy {c['policy']}")
            if c["owner"] not in self.registry.people:
                problems.append(f"{c['control_id']}: unknown owner {c['owner']}")
        for r in self.risks.values():
            problems += [f"{r['risk_id']}: unknown control {c}" for c in r["controls"] if c not in self.controls]
            problems += [f"{r['risk_id']}: unknown asset {a}" for a in r["assets"] if a not in self.registry.assets]
        return problems

    # ---- evidence ----

    def _retest(self, finding_id):
        """What the Blue Team wrote about a Red finding (its record names the finding id), or None."""
        return next((i for i in self.incidents if finding_id in UUID.findall(i["explanation"])), None)

    def evidence(self, control_id):
        """Red findings that got past the control, and Blue incidents in which it was at work."""
        control, found = self.controls[control_id], []
        for f in self.findings:
            weaknesses = {f["cwe_id"], *(s["cwe_id"] for s in f["chain_steps"])}
            if f["target_asset"] in control["assets"] and weaknesses & set(control.get("fails_on_cwe", [])):
                retest = self._retest(f["finding_id"])
                blocked = bool(retest) and retest["residual_status"] in ("mitigated", "contained")
                found.append({"team": "Red", "id": f["finding_id"], "asset": f["target_asset"], "time": f["timestamp_utc"],
                              "result": "control failed", "what": f["chain_steps"][-1]["description"],
                              "now": "blocked for now by a Blue Team virtual patch" if blocked else "still open"})
        for i in self.incidents:
            if (not UUID.search(i["explanation"]) and i["target_asset"] in control["assets"]
                    and i["mitre_technique_id"] in control.get("watches_mitre", [])):
                found.append({"team": "Blue", "id": i["incident_id"], "asset": i["target_asset"], "time": i["timestamp_utc"],
                              "result": "attack detected", "what": f"{i['mitre_technique_id']}, action {i['containment_action']}",
                              "now": i["residual_status"].replace("_", " ")})
        return found

    # ---- gaps ----

    def assets_for(self, framework_id):
        return [a for a, asset in self.registry.assets.items()
                if framework_id in map(framework_key, asset["applicable_standards"])]

    def assess(self, requirement):
        """Status of one clause, what is missing, and the controls behind the answer."""
        needed, limits = find_duties(requirement), time_limits(requirement)
        req_id, marked = requirement["req_id"], self.assets_for(requirement["framework_id"])
        in_scope = set(marked or self.registry.assets)  # a framework no asset is marked for is checked on all of them
        core = [d for d in needed if d in CORE]
        linked = [c for c in self.controls.values()
                  if (set(core) & set(c["duties"]) or req_id in c.get("also_meets", [])) and in_scope & set(c["assets"])]
        missing = []
        if linked:
            missing += [LABELS[d] for d in needed if not any(d in c["duties"] for c in linked)]
            for kind, (hours, words) in limits.items():
                if not any(self._fast_enough(kind, hours, c["limits"]) for c in linked):
                    ours = [c["limits"][kind][1] for c in linked if kind in c["limits"]]
                    missing.append(f"time: {words} (ours: {', '.join(ours) or 'no time limit'})")
            covered = {a for c in linked for a in [*c["assets"], *c.get("not_applicable", {})]}
            missing += [f"not applied to {a}" for a in marked if a not in covered]
        failed = [c["control_id"] for c in linked
                  if any(e["team"] == "Red" and e["asset"] in in_scope for e in self.evidence(c["control_id"]))]
        if not core and not linked:
            status = "check by hand"
        elif not linked:
            status, missing = "not met", [LABELS[d] for d in core]
        else:
            status = "drift" if failed else "partly met" if missing else "met"
        checked = self.models.for_clause(req_id) if status == "check by hand" else []  # ISO 42001: ask the AI register
        if checked:
            missing = [f"{model_id}: {c['question']} {c['reason']}" for model_id, c in checked if c["result"] == "gap"]
            status = "not met" if len(missing) == len(checked) else "partly met" if missing else "met"
        return {"req_id": req_id, "title": requirement["title"], "status": status, "missing": missing,
                "controls": [c["control_id"] for c in linked], "failed_controls": failed,
                "ai_models": [model_id for model_id, _ in checked]}

    @staticmethod
    def _fast_enough(kind, hours, ours):
        if kind not in ours:
            return False
        mine = ours[kind][0]
        return hours is None or mine is not None and (mine >= hours if kind == "keep" else mine <= hours)

    def gaps(self, framework_id):
        return [self.assess(r) for r in self.mapper.relevant(framework_id)]

    def nuances(self):
        """Controls that are enough for one framework and not for another: the reason to look at both."""
        rows = {c: {"control_id": c, "enough_for": [], "not_enough_for": []} for c in self.controls}
        for framework_id in self.mapper.frameworks:
            for g in self.gaps(framework_id):
                mine = [m for m in g["missing"] if not m.startswith("not applied")]
                for c in g["controls"] if len(g["controls"]) == 1 else []:
                    side = "not_enough_for" if mine else "enough_for"
                    rows[c][side].append({"req_id": g["req_id"], "missing": mine})
        return [r for r in rows.values() if r["enough_for"] and r["not_enough_for"]]

    def drift(self):
        """Every failed control with the proof and all clauses, in all frameworks, that relied on it."""
        rows = []
        for control_id, control in self.controls.items():
            proof = [e for e in self.evidence(control_id) if e["team"] == "Red"]
            if proof:
                rows.append({"control_id": control_id, "name": control["name"], "proof": proof, "clauses": []})
        for framework_id in self.mapper.frameworks:
            for g in self.gaps(framework_id):
                for row in rows:
                    if row["control_id"] in g["failed_controls"]:
                        row["clauses"].append(g["req_id"])
        return rows

    # ---- traceability ----

    def trace(self, req_id):
        """One clause followed to the risks. A missing link is reported, never left out silently."""
        requirement = self.mapper.requirement(req_id)
        result = self.assess(requirement) | {"text": requirement["text"], "page": requirement.get("page"), "chain": []}
        for c in result["controls"]:
            control = self.controls[c]
            risks = [{"risk_id": r["risk_id"], "title": r["title"]} for r in self.risks.values() if c in r["controls"]]
            evidence = self.evidence(c)
            broken = ([] if evidence else ["no Red or Blue evidence yet"]) + ([] if risks else ["no risk linked"])
            result["chain"].append({
                "control_id": c, "name": control["name"], "text": control["text"], "owner": control["owner"],
                "policy": {k: self.policies[control["policy"]][k] for k in ("policy_id", "title")}, "evidence": evidence, "risks": risks, "missing_links": broken})
        return result
