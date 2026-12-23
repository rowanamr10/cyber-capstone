"""Step 3.6 - register of the AI models we use and what governs them (SRS M08-04, ISO/IEC 42001, GDPR, PDPL).

Every model is checked with the same questions. A claim such as "it never sees user names" names the file and the words
that prove it, and the platform looks whether they are still there. If somebody changes the code, the claim fails.
"""
import json

from grc.registry import ROOT

REPOSITORY = ROOT.parent


def _claim(name):
    def check(model, register):
        claim = model.get(name)
        if not claim:
            return "gap", "nothing is written down"
        if claim.get("gap"):
            return "gap", claim["gap"]
        if claim.get("file") and not register.proven(claim):
            return "gap", f"the proof is no longer in {claim['file']}"
        return "ok", claim["text"]
    return check


def _transfer(model, register):
    if model["hosting"] != "external":
        return "ok", "runs on our own computer, nothing is sent out"
    if not model.get("personal_data"):
        return "ok", "external, but it gets no personal data"
    return "gap", "personal data would leave to an outside provider: a contract and a transfer licence are needed first"


def _injection(model, register):
    if model["kind"] != "llm":
        return "ok", "not a language model, it follows no instructions in text"
    if _attacks(model, register)[0] == "gap":
        return "gap", "a protection exists, but a verified attack got past it"
    return _claim("injection_controls")(model, register)


def _attacks(model, register):
    found = [f for f in register.findings if f["target_asset"] == model.get("asset")]
    if found:
        return "gap", f"the Red Team got past it: {found[0]['chain_steps'][-1]['description']} ({found[0]['finding_id'][:8]})"
    return "ok", "no verified finding against it"


# id, question, clauses it answers, check
CHECKS = [
    ("purpose", "Is it used only for a written purpose?", ["ISO42001:A.9.4"], lambda m, r: ("ok", m["purpose"])),
    ("minimisation", "Does it get only the data it needs?", ["GDPR:Art. 5(1)(c)", "PDPL:Art. 3(1)"], _claim("minimisation")),
    ("transfer", "May its data go where it goes?", ["GDPR:Art. 44", "PDPL:Art. 14", "GDPR:Art. 28(3)"], _transfer),
    ("privileges", "Is there a limit on what it can do alone?", ["ISO42001:A.9.2", "GDPR:Art. 22"], _claim("privileges")),
    ("injection", "Is it protected against instructions hidden in its input?", ["ISO42001:A.6.1.3"], _injection),
    ("attacks", "Did it resist the Red Team?", ["ISO42001:A.6.2.6"], _attacks),
    ("tested", "Was it tested?", ["ISO42001:A.6.2.4"], _claim("tested")),
    ("logging", "Can we see later what it did?", ["ISO42001:A.6.2.8"], _claim("logging")),
    ("data_origin", "Do we know where its training data comes from?", ["ISO42001:A.7.5"], _claim("data_origin")),
    ("impact", "Was its effect on people assessed?", ["ISO42001:A.5.2", "GDPR:Art. 35(1)"], _claim("impact_assessment")),
]
NEEDED = ("model_id", "name", "team", "model", "kind", "hosting", "owner", "purpose", "data")


class ModelRegister:
    def __init__(self, people, findings=(), models=None, repository=REPOSITORY):
        path = ROOT / "data" / "ai_models.json"
        models = models if models is not None else json.loads(path.read_text(encoding="utf-8"))["models"]
        self.models, self.findings, self.repository = {m.get("model_id"): m for m in models}, findings, repository
        problems = [f"{m.get('model_id')}: missing {k}" for m in models for k in NEEDED if not m.get(k)]
        problems += [f"{m['model_id']}: unknown owner {m['owner']}" for m in models if m.get("owner") not in people]
        if problems:
            raise ValueError("Bad AI model register:\n  " + "\n  ".join(problems))

    def proven(self, claim):
        path = self.repository / claim["file"]
        return path.is_file() and claim["find"] in path.read_text(encoding="utf-8")

    def check(self, model_id):
        model = self.models[model_id]
        rows = []
        for name, question, clauses, check in CHECKS:
            result, reason = check(model, self)
            rows.append({"check": name, "question": question, "clauses": clauses, "result": result, "reason": reason})
        return rows

    def report(self):
        """All models with their checks. Models with the most gaps first."""
        rows = [{k: v for k, v in m.items() if k in (*NEEDED, "optional", "asset")} | {"checks": self.check(i)}
                for i, m in self.models.items()]
        return sorted(rows, key=lambda r: -sum(c["result"] == "gap" for c in r["checks"]))

    def for_clause(self, req_id):
        """What the register says about one clause: [(model id, check row)]"""
        return [(i, c) for i in self.models for c in self.check(i) if req_id in c["clauses"]]
