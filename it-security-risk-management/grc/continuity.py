"""Step 3.10 - business impact analysis and recovery sites (SRS M12-01, M12-02).

Two separate rules, never mixed:

    RTO + WRT <= MTD      forward from the failure: running again + work checked, before the damage is too big
    data copy <= RPO      backward from the failure: how much of the newest data may be lost

A plan that breaks the first rule is refused, also in our own data file. The second rule is reported on its own.
Plans are also compared with each other: a system cannot run before the systems that it needs.
"""
import json

from grc.registry import ROOT

FIELDS = ("rto", "wrt", "data_copy")


def load_continuity():
    return json.loads((ROOT / "data" / "continuity.json").read_text(encoding="utf-8"))


class InvalidPlan(ValueError):
    pass


def check_plan(asset, rto, wrt, data_copy):
    """Both rules for one asset, in minutes. Raises InvalidPlan for bad numbers and when RTO + WRT > MTD."""
    values = {"rto": rto, "wrt": wrt, "data_copy": data_copy, "mtd": asset["mtd_minutes"], "rpo": asset["rpo_minutes"]}
    bad = [f"{k} must be a whole number of minutes, zero or more, not {v}" for k, v in values.items()
           if type(v) is not int or v < 0]
    if not bad and rto == 0:
        bad = ["rto cannot be zero: nothing recovers in no time"]
    if bad:
        raise InvalidPlan("; ".join(bad))
    if rto + wrt > values["mtd"]:
        raise InvalidPlan(f"RTO {rto} + WRT {wrt} = {rto + wrt} is more than the MTD {values['mtd']}, "
                          f"{rto + wrt - values['mtd']} minutes too long")
    return {**values, "downtime": rto + wrt, "spare": values["mtd"] - rto - wrt, "rpo_met": data_copy <= values["rpo"]}


class Continuity:
    def __init__(self, threats, data=None):
        """threats: the ThreatModel of step 3.7, which knows the dependencies."""
        self.threats, self.assets = threats, threats.assets
        self.data = data if data is not None else load_continuity()
        self.plans, problems = {}, [f"{a}: no recovery plan" for a in self.assets if a not in self.data["plans"]]
        for asset_id, plan in self.data["plans"].items():
            try:
                self.plans[asset_id] = check_plan(self.assets[asset_id], *(plan.get(f) for f in FIELDS))
            except KeyError:
                problems.append(f"{asset_id}: unknown asset")
            except InvalidPlan as error:
                problems.append(f"{asset_id}: {error}")
        if problems:
            raise ValueError("Bad recovery plans:\n  " + "\n  ".join(problems))

    def latest_start(self, asset_id):
        """The system must run again within this time, for itself and for everything that needs it. (minutes, because of)"""
        limits = [(self.assets[a]["mtd_minutes"] - self.plans[a]["wrt"], a) for a in [asset_id, *self.threats.stops(asset_id)]]
        return min(limits)

    def analysis(self):
        """Every asset with both rules, and the systems it waits for. Most urgent first."""
        rows = []
        for asset_id, plan in self.plans.items():
            slower = {n: self.plans[n]["rto"] for n in self.threats.needs(asset_id) if self.plans[n]["rto"] > plan["rto"]}
            rows.append({"asset_id": asset_id, "name": self.assets[asset_id]["name"], **plan,
                         "waits_for": slower, "possible": not slower})
        return sorted(rows, key=lambda r: r["mtd"])

    # ---- sites ----

    def site_for(self, asset_id):
        """The cheapest site that is fast enough and loses little enough data. None = no site is good enough."""
        start, because = self.latest_start(asset_id)
        rpo = self.assets[asset_id]["rpo_minutes"]
        good = [s for s in self.data["sites"] if s["ready"] <= start and s["data_loss"] <= rpo]
        site = min(good, key=lambda s: s["cost_egp"]) if good else None
        return {"asset_id": asset_id, "must_run_within": start, "because_of": because, "rpo": rpo, "site": site}

    def recommend_sites(self, budget=None):
        """A site per system. With a budget: the most critical systems first, always together with what they need."""
        rows = {a: self.site_for(a) for a in self.assets}
        order = sorted(self.assets, key=lambda a: (self.assets[a]["criticality_tier"], -self.assets[a]["value_egp"]))
        covered, spent = set(), 0
        for asset_id in order:
            group = {asset_id, *self.threats.needs(asset_id)} - covered
            if any(rows[a]["site"] is None for a in group):
                continue
            cost = sum(rows[a]["site"]["cost_egp"] for a in group)
            if budget is None or spent + cost <= budget:
                covered |= group
                spent += cost
        for a, row in rows.items():
            row["covered"] = a in covered
        return {"budget_egp": budget, "cost_egp": spent, "cost_for_all_egp": sum(r["site"]["cost_egp"] for r in rows.values() if r["site"]),
                "systems": [rows[a] for a in order]}
