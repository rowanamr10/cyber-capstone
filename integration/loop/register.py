"""What people change on the platform: new risks, new assessments, recovery plans and supplier contracts.

The project data in it-security-risk-management/data/ is never touched. The changes are kept in one file of the platform and
put on top of the project data at every start. The GRC rules stay the judge: every value goes through its own checks.
"""
import json

from grc.continuity import check_plan
from grc.live import utc_now
from grc.registry import write_json
from grc.risk import RiskRegister
from grc.sla import audit_sla

class Register:
    def __init__(self, parts, folder):
        """parts: grc.workspace.build of the running GRC."""
        self.w, self.path = parts, folder / "register.json"
        self.data = {"risks": {}, "plans": {}, "contracts": []}
        if self.path.exists():
            self.data |= json.loads(self.path.read_text(encoding="utf-8"))
        for risk in self.data["risks"].values():
            self._use(risk)
        for asset_id, plan in self.data["plans"].items():
            self._use_plan(asset_id, plan)

    def _save(self):
        write_json(self.path, self.data)

    # ---- risks ----

    def _use(self, risk):
        self.w.compliance.risks[risk["risk_id"]] = risk
        self.w.treatment.data["avoid"].setdefault(risk["risk_id"], {
            "action": "stop the activity", "cost_egp": None, "note": "nobody has estimated this yet"})
        self.w.register.risks[risk["risk_id"]] = risk  # shared with the live scores and the treatments

    def risks(self):
        return list(self.w.register.risks.values())

    def add(self, title, assets, controls, owner, values, by, reason):
        registry = self.w.compliance.registry
        if len(title.strip()) < 8:
            raise ValueError("the title needs at least 8 characters: say what could happen")
        if any(r["title"].lower() == title.strip().lower() for r in self.risks()):
            raise ValueError("a risk with this title is already in the register")
        if not assets or any(a not in registry.assets for a in assets):
            raise ValueError("choose at least one asset of the registry")
        if any(c not in self.w.compliance.controls for c in controls):
            raise ValueError("unknown control")
        if registry.people.get(owner, {}).get("role") != "risk_owner":
            raise ValueError("the owner must be a risk owner")
        number = max(int(r["risk_id"][2:]) for r in self.risks()) + 1
        return self._store({"risk_id": f"R-{number:02}", "title": title.strip(), "assets": assets, "controls": controls,
                            "owner": owner, **values}, by, reason, "new")

    def assess(self, risk_id, values, by, reason):
        if risk_id not in self.w.register.risks:
            raise ValueError(f"unknown risk {risk_id}")
        old = self.w.register.risks[risk_id]
        if old["owner"] != by and self.w.compliance.registry.people[by]["role"] != "ciso":
            raise PermissionError(f"only the risk owner {old['owner']} or the CISO assesses {risk_id}")
        return self._store(old | values, by, reason, "assessed again")

    def _store(self, risk, by, reason, status):
        if not reason.strip():
            raise ValueError("an assessment needs a reason")
        RiskRegister([risk])  # refuses anything that is not a whole number from 1 to 5
        live, risk_id = self.w.live, risk["risk_id"]
        with live._lock:
            before = live.scores().get(risk_id)
            self._use(risk)
            after = live.scores()[risk_id]
            self.data["risks"][risk_id] = risk
            self._save()
            changes = [{"risk_id": risk_id, "title": risk["title"], "before": before and before["stages"], "after": after["stages"]}]
            live.history.append({"utc": utc_now(), "team": "GRC", "id": risk_id, "asset": risk["assets"][0], "by": by,
                                 "what": reason.strip(), "status": status, "changes": changes})
            live._save()
        return after

    # ---- recovery plans ----

    def _use_plan(self, asset_id, plan):
        checked = check_plan(self.w.continuity.assets[asset_id], plan["rto"], plan["wrt"], plan["data_copy"])
        self.w.continuity.plans[asset_id] = checked
        return checked

    def save_plan(self, asset_id, plan, by, reason):
        if asset_id not in self.w.continuity.assets:
            raise ValueError(f"unknown asset {asset_id}")
        if not reason.strip():
            raise ValueError("a new plan needs a reason")
        checked = self._use_plan(asset_id, plan)  # refused when RTO + WRT is more than the MTD
        self.data["plans"][asset_id] = {**plan, "by": by, "reason": reason.strip(), "utc": utc_now()}
        self._save()
        return checked

    # ---- supplier contracts ----

    def add_contract(self, supplier, asset_id, file_name, content, by):
        if len(supplier.strip()) < 2:
            raise ValueError("give the name of the supplier")
        assets = self.w.compliance.registry.assets
        if asset_id and asset_id not in assets:
            raise ValueError(f"unknown asset {asset_id}")
        row = {"contract_id": f"C-{len(self.data['contracts']) + 1:03}", "supplier": supplier.strip(), "asset": asset_id or None,
               "file": file_name, "by": by, "utc": utc_now(), **audit_sla(content, assets.get(asset_id))}
        self.data["contracts"].append(row)
        self._save()
        return row
