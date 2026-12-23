"""Step 3.7 - scores the risk register with a method that the analyst chooses (SRS M10-01).

The register holds neutral estimates from 1 to 5 (data/risks.json). A method (data/risk_methods.json) says how to convert
them to its own scales and how to combine them. Every table, weight and limit is in that file, and every score comes with
its steps, so nobody has to trust a number. No AI is involved: the same input always gives the same score.

The methods use different scales. Compare their levels (low, medium, high), never their numbers.
"""
import json

from grc.registry import ROOT

AREAS = ("reputation", "financial", "productivity", "safety", "legal")
LEVELS = ("low", "medium", "high")
FIVE = ("very low", "low", "medium", "high", "very high")


def to_three(x):
    return 1 if x <= 2 else 2 if x == 3 else 3


def to_four(x):
    return min(x, 4)


def round_half_up(x):
    return int(x + 0.5)  # round() would turn 2.5 into 2 and 3.5 into 4


def _likelihood(risk):
    return round_half_up((risk["threat"] + risk["weakness"]) / 2)


def _worst(risk):
    return max(risk["impact"].values())


def _matrix(risk, m):
    likelihood, impact = _likelihood(risk), _worst(risk)
    result = m["matrix"][likelihood - 1][impact - 1]
    return result, [f"likelihood {FIVE[likelihood - 1]} (threat {risk['threat']}, weakness {risk['weakness']})",
                    f"impact {FIVE[impact - 1]} (highest area)", f"table: {result}"]


def _sum(risk, m):
    asset, threat, ease = _worst(risk) - 1, to_three(risk["threat"]) - 1, to_three(risk["weakness"]) - 1
    return asset + threat + ease, [f"asset value {asset} of 4", f"threat {threat} of 2", f"ease of exploitation {ease} of 2",
                                   f"sum {asset + threat + ease} of 8"]


def _octave(risk, m):
    parts = {a: m["ranking"][a] * to_three(risk["impact"][a]) for a in AREAS}
    score, probability = sum(parts.values()), LEVELS[to_three(_likelihood(risk)) - 1]
    band = next(i for i, (low, _) in enumerate(m["score_bands"]) if score >= low)
    pool = m["pools"][probability][band]
    return pool, ["impact x rank: " + ", ".join(f"{a} {v}" for a, v in parts.items()), f"relative risk score {score}",
                  f"probability {probability}", f"pool {pool} of 4 (1 is the worst)"]


def _cramm(risk, m):
    asset, threat, vulnerability = _worst(risk) * 2, risk["threat"], to_three(risk["weakness"])
    result = m["matrix"][asset - 1][(threat - 1) * 3 + vulnerability - 1]
    return result, [f"asset value {asset} of 10", f"threat {threat} of 5", f"vulnerability {vulnerability} of 3",
                    f"table: {result} of 7"]


def _grid4(risk, m):
    impact, likelihood = to_four(_worst(risk)), to_four(_likelihood(risk))
    result = m["matrix"][impact - 1][likelihood - 1]
    return result, [f"impact {impact} of 4", f"likelihood {likelihood} of 4", f"table: {result}"]


def _weighted(risk, m):
    def mean(values):
        total = sum(m["weights"][k] for k in values)
        return sum(m["weights"][k] * v for k, v in values.items()) / total
    likelihood = mean({k: risk[k] for k in ("threat", "weakness")})
    impact = mean(risk["impact"])
    score = round_half_up(likelihood * impact / 25 * 100)
    return score, [f"weighted likelihood {likelihood:.1f} of 5", f"weighted impact {impact:.1f} of 5",
                   f"score {score} of 100"]


FORMULAS = {"matrix": _matrix, "sum": _sum, "octave": _octave, "cramm": _cramm, "grid4": _grid4, "weighted": _weighted}


def load_methods():
    rows = json.loads((ROOT / "data" / "risk_methods.json").read_text(encoding="utf-8"))["methods"]
    return {m["method_id"]: m for m in rows}


def level_of(result, method):
    for level, limits in method["levels"].items():
        if result in limits if method["formula"] in ("matrix", "octave") else limits[0] <= result <= limits[1]:
            return level
    raise ValueError(f"{method['method_id']}: no level for the result {result}")


class RiskRegister:
    def __init__(self, risks, methods=None):
        self.risks = {r["risk_id"]: r for r in risks}
        self.methods = methods if methods is not None else load_methods()
        problems = [f"{m['method_id']}: unknown formula {m['formula']}" for m in self.methods.values()
                    if m["formula"] not in FORMULAS]
        for r in risks:
            values = {"threat": r.get("threat"), "weakness": r.get("weakness"),
                      **{f"impact {a}": (r.get("impact") or {}).get(a) for a in AREAS}}
            problems += [f"{r['risk_id']}: {k} must be a whole number from 1 to 5, not {v}" for k, v in values.items()
                         if type(v) is not int or not 1 <= v <= 5]
        if problems:
            raise ValueError("Bad risk data:\n  " + "\n  ".join(problems))

    def with_weights(self, weights):
        """The CUSTOM method with the analyst's own weights, for example {"financial": 3}."""
        custom = self.methods["CUSTOM"]
        unknown = set(weights) - set(custom["weights"])
        if unknown:
            raise ValueError(f"unknown weight {', '.join(sorted(unknown))}, use: {', '.join(custom['weights'])}")
        merged = custom["weights"] | weights
        if min(merged.values()) < 0 or not merged["threat"] + merged["weakness"] or not sum(merged[a] for a in AREAS):
            raise ValueError("weights cannot be negative, and likelihood and impact each need a weight above zero")
        return RiskRegister(list(self.risks.values()), self.methods | {"CUSTOM": custom | {"weights": merged}})

    def score(self, risk_id, method_id="NIST"):
        risk, method = self.risks[risk_id], self.methods[method_id]
        result, steps = FORMULAS[method["formula"]](risk, method)
        level = level_of(result, method)
        return {"risk_id": risk_id, "title": risk["title"], "owner": risk["owner"], "method_id": method_id,
                "result": result, "level": level, "steps": [*steps, f"level {level}"]}

    def assess(self, method_id="NIST"):
        """All risks with one method, worst first."""
        def worst(s):
            size = FIVE.index(s["result"]) if s["result"] in FIVE else s["result"]
            return -LEVELS.index(s["level"]), size if method_id == "OCTAVE" else -size  # OCTAVE pool 1 is the worst
        return sorted((self.score(r, method_id) for r in self.risks), key=worst)

    def compare(self):
        """Every risk with every method. agree: do all methods give the same level?"""
        rows = []
        for risk_id, risk in self.risks.items():
            levels = {m: self.score(risk_id, m)["level"] for m in self.methods}
            rows.append({"risk_id": risk_id, "title": risk["title"], "levels": levels, "agree": len(set(levels.values())) == 1})
        return rows
