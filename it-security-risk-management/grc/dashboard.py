"""Step 3.11 - what each role sees, and the log of who did what (SRS M01-06).

Four workspaces with their own data. Each one gets only what the job needs: the Red operator never sees values or owners,
the SOC analyst never sees the budget. This separates the views. It is not a login: that belongs to the bonus part.
"""
import json
import threading
from collections import Counter

from grc.compliance import STATUSES
from grc.live import utc_now

WORKS_AS = {"red": ["red_operator"], "soc": ["soc_analyst", "compliance_officer"], "admin": ["admin"],
            "ciso": ["ciso", "risk_owner", "compliance_officer"]}  # whose names each workspace offers
ROLES = {"red": "Red operator", "soc": "SOC analyst", "ciso": "CISO and risk owner", "admin": "Platform admin"}


class Audit:
    """One line per action, only ever added to. Texts and passphrases are not logged, only who, what and the result."""

    def __init__(self, folder):
        self.path, self._lock = folder / "audit.jsonl", threading.Lock()

    def record(self, source, person, action, result):
        row = {"utc": utc_now(), "source": source, "person": person or "not given", "action": action, "result": result}
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def last(self, count=100):
        """Newest first."""
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()[-count:]][::-1]


class Dashboard:
    def __init__(self, w):
        """w: the parts of the platform from workspace.build"""
        self.w, self.registry = w, w.compliance.registry

    def view(self, role):
        people = [p for r in WORKS_AS[role] for p in self.registry.people.values() if p["role"] == r]
        return {"role": ROLES[role], "people": people} | getattr(self, f"_{role}")()

    def _findings(self):
        """Red findings with what Blue answered."""
        answers = {e["id"]: e["now"] for r in self.w.live.scores().values() for e in r["evidence"] if e["team"] == "Red"}
        return [{"finding_id": f["finding_id"], "asset": f["target_asset"], "cwe": f["cwe_id"], "steps": len(f["chain_steps"]),
                 "what": f["chain_steps"][-1]["description"], "utc": f["timestamp_utc"],
                 "now": answers.get(f["finding_id"], "no risk linked: a person must look at it")} for f in self.w.live.findings]

    def _red(self):
        threats = [t for a in self.registry.assets for t in self.w.threats.stride(a)]
        return {"assets": self.registry.profiles, "findings": self._findings(),
                "threats": [{k: t[k] for k in ("threat_id", "asset_id", "stride", "text", "status")} for t in threats],
                "threat_count": Counter(t["status"] for t in threats)}

    def _soc(self):
        rows = []
        for i in self.w.live.incidents:
            r = self.w.reviews.review(i["incident_id"])
            rows.append({"incident_id": i["incident_id"], "asset": i["target_asset"], "technique": i["mitre_technique_id"],
                         "status": i["residual_status"], "action": i["containment_action"], "utc": i["timestamp_utc"],
                         "times": r["times"] or [], "risks": [x["risk_id"] for x in r["risks"]]})
        return {"incidents": rows, "breaches": self._breaches(), "personal_data_assets": self._personal()}

    def _ciso(self):
        frameworks = self.w.compliance.mapper.frameworks
        scores = self.w.live.scores()
        return {
            "risks": list(scores.values()),
            "compliance": [{"framework_id": f, "name": frameworks[f]["name"], "counts": {s: n for s in STATUSES if (n := c[s])}, "total": sum(c.values())}
                           for f in frameworks for c in [Counter(g["status"] for g in self.w.compliance.gaps(f))]],
            "treatments": [{k: t[k] for k in ("risk_id", "title", "level", "ale", "recommended", "warning")}
                           for t in map(self.w.treatment.workbench, self.w.treatment.risks)],
            "decisions": [{**d, "may_sign": sorted(self.w.decisions.who_may_sign(d)) if d["today"] == "waiting" else []}
                          for d in self.w.decisions.all()],
            "recovery": self.w.continuity.analysis(), "single_points_of_failure": self.w.threats.single_points_of_failure(),
            "breaches": self._breaches(), "policies": list(self.w.compliance.policies)}

    def _admin(self):
        models = [{"model_id": m["model_id"], "name": m["name"], "team": m["team"], "checks": len(m["checks"]),
                   "gaps": [f"{c['question']} {c['reason']}" for c in m["checks"] if c["result"] == "gap"]} for m in self.w.compliance.models.report()]
        return {"assets": [{k: a[k] for k in ("asset_id", "name", "criticality_tier", "owner", "value_egp", "depends_on")}
                           for a in self.registry.assets.values()],
                "all_people": list(self.registry.people.values()), "models": models, "audit": self.w.audit.last(),
                "frameworks": [{"framework_id": f, "name": x["name"], "requirements": len(x["requirements"])}
                               for f, x in self.w.compliance.mapper.frameworks.items()]}

    def _breaches(self):
        return [{k: b[k] for k in ("breach_id", "asset", "what", "aware_utc", "law_to_check")} | {"clock": self.w.breaches.clock(b), "draft": self.w.breaches.draft(b)}
                for b in self.w.breaches.all()]

    def _personal(self):
        return [a for a, x in self.registry.assets.items() if "personal" in x["data"]]
