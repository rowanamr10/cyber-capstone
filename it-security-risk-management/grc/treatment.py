"""Step 3.9 - what to do about each risk, and the best use of a budget (SRS M11-01, M11-02).

Money, with the usual formulas:
    SLE  loss of one event  = value of the assets x share that is lost
    ARO  events per year    = attempts per year x success rate
    ALE  loss per year      = SLE x ARO
    net benefit             = ALE before - ALE after - yearly cost

It starts from the residual risk of step 3.8, so an open Red finding makes the matching safeguard worth more.

Choosing safeguards for a budget is a 0/1 knapsack problem, with one difficulty: two safeguards on the same risk overlap.
Each one removes a share of what the others leave, so their values cannot simply be added. With this few options we try
every combination, and the answer is the best one, not an approximation. No AI is involved.
"""
import json
from itertools import combinations

from grc.registry import ROOT

STRATEGIES = ("mitigate", "transfer", "avoid", "accept")
MONEY_AREAS = ("financial", "productivity", "legal")  # reputation and safety are not turned into money
MAX_OPTIONS = 16  # 65,536 combinations. More than that needs an integer programming solver


class Treatment:
    def __init__(self, live, data=None):
        """live: the LiveRisk of step 3.8."""
        path = ROOT / "data" / "treatments.json"
        self.live, self.data = live, data if data is not None else json.loads(path.read_text(encoding="utf-8"))
        self.options = {o["option_id"]: o for o in self.data["options"]}
        self.risks = live.register.risks
        problems = [f"more than {MAX_OPTIONS} options"] if len(self.options) > MAX_OPTIONS else []
        for i, o in self.options.items():
            if o["strategy"] not in ("mitigate", "transfer") or not o["cost_egp"] > 0:
                problems.append(f"{i}: needs the strategy mitigate or transfer, and a cost above zero")
            problems += [f"{i}: unknown risk {r}" for r in o["reduces"] if r not in self.risks]
            problems += [f"{i}: the share for {r} must be between 0 and 1" for r, x in o["reduces"].items() if not 0 < x <= 1]
            if o["control"] and o["control"] not in live.compliance.controls:
                problems.append(f"{i}: unknown control {o['control']}")
        problems += [f"{r}: nothing about avoiding it" for r in self.risks if r not in self.data["avoid"]]
        if problems:
            raise ValueError("Bad treatment data:\n  " + "\n  ".join(problems))

    # ---- money ----

    def loss(self, risk_id, stage):
        """SLE, ARO and ALE of one risk in one stage of step 3.8."""
        risk = self.risks[risk_id]
        value = sum(self.live.compliance.registry.assets[a]["value_egp"] for a in risk["assets"])
        share = self.data["loss_share"][max(risk["impact"][a] for a in MONEY_AREAS) - 1]
        aro = self.data["attempts_per_year"][stage["threat"] - 1] * self.data["success_rate"][stage["weakness"] - 1]
        return {"asset_value": value, "sle": value * share, "aro": aro, "ale": value * share * aro}

    def losses(self):
        return {r: self.loss(r, s["stages"]["residual"])["ale"] for r, s in self.live.scores().items()}

    def after(self, chosen, losses):
        """Yearly loss of every risk with these options in place."""
        left = dict(losses)
        for i in chosen:
            for r, share in self.options[i]["reduces"].items():
                if r in left:
                    left[r] *= 1 - share
        return left

    # ---- budget ----

    def _best(self, options, losses, budget):
        """The combination with the highest net benefit. When two are equal, the cheaper one."""
        best, total = ((), 0.0, 0), sum(losses.values())
        for size in range(1, len(options) + 1):
            for chosen in combinations(options, size):
                cost = sum(self.options[i]["cost_egp"] for i in chosen)
                if cost > budget:
                    continue
                net = total - sum(self.after(chosen, losses).values()) - cost
                if (net, -cost) > (best[1], -best[2]):
                    best = (chosen, net, cost)
        return best

    def optimize(self, budget):
        if budget < 0:
            raise ValueError("the budget cannot be negative")
        losses = self.losses()
        chosen, net, cost = self._best(tuple(self.options), losses, budget)
        left, before = self.after(chosen, losses), sum(losses.values())
        rows = []
        for i in chosen:  # what is lost without this one, the fair value of an option that overlaps with others
            without = sum(self.after([c for c in chosen if c != i], losses).values())
            rows.append({**self.options[i], "worth_egp": round(without - sum(left.values()))})
        return {"budget_egp": budget, "cost_egp": cost, "chosen": rows,
                "not_chosen": [i for i in self.options if i not in chosen],
                "loss_before_egp": round(before), "loss_after_egp": round(sum(left.values())), "net_benefit_egp": round(net),
                "return_percent": round(net / cost * 100) if cost else 0,
                "risks": [{"risk_id": r, "before_egp": round(losses[r]), "after_egp": round(left[r])} for r in losses]}

    # ---- the four strategies ----

    def workbench(self, risk_id):
        """Mitigate, transfer, avoid and accept for one risk, judged on this risk alone."""
        score = self.live.scores()[risk_id]
        now = self.loss(risk_id, score["stages"]["residual"])
        mine, rows = {risk_id: now["ale"]}, {}
        for strategy in ("mitigate", "transfer"):
            useful = tuple(i for i, o in self.options.items() if o["strategy"] == strategy and risk_id in o["reduces"])
            chosen, net, cost = self._best(useful, mine, float("inf"))
            what = ", ".join(self.options[i]["name"] for i in chosen) if chosen else (
                "costs more than it saves for this risk alone" if useful else "no option in the catalogue")
            rows[strategy] = {"possible": bool(chosen), "what": what, "options": list(chosen), "cost_egp": cost,
                              "loss_after_egp": round(self.after(chosen, mine)[risk_id]), "net_benefit_egp": round(net)}
        avoid = self.data["avoid"][risk_id]
        possible = avoid["cost_egp"] is not None
        rows["avoid"] = {"possible": possible, "what": f"{avoid['action']}: {avoid['note']}", "options": [],
                         "cost_egp": avoid["cost_egp"] or 0, "loss_after_egp": 0 if possible else round(now["ale"]),
                         "net_benefit_egp": round(now["ale"] - avoid["cost_egp"]) if possible else 0}
        rows["accept"] = {"possible": True, "what": "live with it until a fixed date, only with a signature", "options": [],
                          "cost_egp": 0, "loss_after_egp": round(now["ale"]), "net_benefit_egp": 0}
        best = max((s for s in STRATEGIES if rows[s]["possible"]), key=lambda s: rows[s]["net_benefit_egp"])
        level = score["stages"]["residual"]["level"]
        return {"risk_id": risk_id, "title": score["title"], "owner": score["owner"], "level": level, **{k: round(v, 4) for k, v in now.items()},
                "strategies": rows, "recommended": best,
                "warning": "the level is high: money alone is not a reason to accept" if best == "accept" and level == "high" else None}
