"""Step 3.6 - generates the internal documents in three tiers (SRS M08-03).

    tier 1  policy      executives   why, and what we commit to            no numbers, no technology
    tier 2  standard    managers     measurable rules, assets, clauses     what must be true
    tier 3  procedure   operators    numbered steps, who, when, record     how to do it

Tier 2 is built from the controls and from the gaps of step 3.5: when a framework asks for more than we do, the stricter
rule is written in as a required change with its clause. Every document is a draft until a person approves it.
"""
import json
import re

from grc.mapping import find_duties
from grc.registry import ROOT

FOLDER = ROOT / "out" / "policies"
TIERS = {1: "Policy", 2: "Standard", 3: "Procedure"}
TECHNICAL = re.compile(r"\d|\b(?:firewall|MFA|SQL|password|server|AES|TLS|port|script|click|install)s?\b", re.I)


def load_procedures():
    rows = json.loads((ROOT / "data" / "procedures.json").read_text(encoding="utf-8"))["procedures"]
    return {r["control_id"]: r for r in rows}


def check_tier(tier, content):
    """What makes this content wrong for its tier. Empty list = it fits.

    content: tier 1 a list of commitments, tier 2 a list of rules, tier 3 a procedure {who, when, steps, record}
    """
    if tier == 1:
        return [f"too technical for a policy: {c}" for c in content if TECHNICAL.search(c)]
    if tier == 2:
        return [f"not a rule (no shall): {c}" for c in content if not re.search(r"\bshall\b|\bmust\b", c)]
    problems = [f"no {k}" for k in ("who", "when", "record") if not content.get(k)]
    if len(content.get("steps") or []) < 3:
        problems.append("fewer than 3 steps")
    return problems + [f"a rule, not a step: {s}" for s in content.get("steps") or [] if re.search(r"\bshall\b", s)]


class PolicyWriter:
    def __init__(self, compliance, procedures=None):
        self.c = compliance
        self.procedures = procedures if procedures is not None else load_procedures()
        self.approver = next(p["name"] for p in compliance.registry.people.values() if p["role"] == "ciso")
        self.served, self.changes = self._demands()
        self.lessons = {}  # control -> [(change, source)] from signed after-action reviews (step 3.10)
        problems = [f"{p['policy_id']}: {x}" for p in compliance.policies.values() for x in check_tier(1, p["commitments"])]
        for control_id, control in compliance.controls.items():
            problems += [f"{control_id}: {x}" for x in check_tier(2, [control["text"]])]
            problems += [f"{control_id}: {x}" for x in check_tier(3, self.procedures.get(control_id, {}))]
        if problems:
            raise ValueError("Bad policy data:\n  " + "\n  ".join(problems))

    def _demands(self):
        """control -> clauses it serves, and control -> {what is missing: clauses that ask for it}"""
        served = {c: [] for c in self.c.controls}
        changes = {c: {} for c in self.c.controls}
        for framework_id in self.c.mapper.frameworks:
            if not self.c.assets_for(framework_id):
                continue  # no asset of ours is under this framework
            for r in self.c.mapper.relevant(framework_id):
                result = self.c.assess(r)
                for control_id in result["controls"]:
                    served[control_id].append(r["req_id"])
                if result["controls"]:  # the change belongs to the control closest to the clause
                    duties = set(find_duties(r))
                    closest = max(result["controls"], key=lambda c: len(duties & set(self.c.controls[c]["duties"])))
                    for m in result["missing"]:
                        changes[closest].setdefault(m, []).append(r["req_id"])
        return served, changes

    def controls_of(self, policy_id):
        return [c for c in self.c.controls.values() if c["policy"] == policy_id]

    def ids(self, policy_id):
        """The three documents of one topic."""
        topic = policy_id.removeprefix("POL-")
        return {1: policy_id, 2: f"STD-{topic}", 3: f"SOP-{topic}"}

    def _head(self, tier, policy, reader):
        ids, person = self.ids(policy["policy_id"]), self.c.registry.people[policy["owner"]]["name"]
        lines = [f"# {ids[tier]}: {policy['title'].removesuffix(' policy')} {TIERS[tier].lower()}", "",
                 f"- Tier {tier} of 3, written for {reader}", f"- Owner: {person}",
                 f"- Status: DRAFT, not valid until {self.approver} approves it"]
        if tier > 1:
            lines.append(f"- Carries out: {ids[tier - 1]}")
        if tier < 3:
            lines.append(f"- Carried out by: {ids[tier + 1]}")
        return [*lines, ""]

    def write(self, policy_id, tier, approval=None):
        """One document as Markdown. approval: the signed decision of step 3.9, only when it is still valid."""
        policy, controls = self.c.policies[policy_id], self.controls_of(policy_id)
        text = "\n".join({1: self._policy, 2: self._standard, 3: self._procedure}[tier](policy, controls)) + "\n"
        if approval:
            signer = self.c.registry.people[approval["signed_by"]]["name"]
            text = text.replace(f"DRAFT, not valid until {self.approver} approves it",
                                f"APPROVED by {signer} on {approval['signed_utc'][:10]} ({approval['decision_id']})", 1)
        return text

    def _policy(self, policy, controls):
        frameworks = self.c.mapper.frameworks
        used = sorted({frameworks[r.split(":")[0]]["name"] for c in controls for r in self.served[c["control_id"]]})
        return [*self._head(1, policy, "management and all staff"),
                "## Why", "", policy["why"], "",
                "## What we commit to", "", *[f"- {c}" for c in policy["commitments"]], "",
                "## Exceptions", "", f"Only {self.approver} can approve an exception, in writing and with an end date.", "",
                "## Laws and standards behind it", "", *[f"- {n}" for n in used]]

    def _standard(self, policy, controls):
        lines, number = self._head(2, policy, "managers and asset owners"), 0
        for control in controls:
            number += 1
            control_id = control["control_id"]
            lines += [f"## Rule {number}: {control['name']} ({control_id})", "", control["text"], "",
                      f"- Applies to: {', '.join(control['assets'])}"]
            lines += [f"- Does not apply to {a}: {why}" for a, why in control.get("not_applicable", {}).items()]
            lines.append(f"- Serves: {', '.join(self.served[control_id]) or 'no clause'}")
            if self.changes[control_id]:
                lines += ["", "Required changes, so that the rule is enough for every framework that applies to us:", ""]
                lines += [f"- [ ] {m}. Asked by {', '.join(refs)}" for m, refs in self.changes[control_id].items()]
            if self.lessons.get(control_id):
                lines += ["", "Required changes, learned from incidents:", ""]
                lines += [f"- [ ] {change}. Asked by {source}" for change, source in self.lessons[control_id]]
            lines.append("")
        return lines[:-1]

    def _procedure(self, policy, controls):
        lines = self._head(3, policy, "the people who do the work")
        for control in controls:
            p = self.procedures[control["control_id"]]
            lines += [f"## {control['name']} ({control['control_id']})", "", f"- Who: {p['who']}", f"- When: {p['when']}", "",
                      *[f"{n}. {step}" for n, step in enumerate(p["steps"], start=1)], "",
                      f"Keep as proof: {p['record']}", ""]
        return lines[:-1]

    def save_all(self, folder=FOLDER, approvals=None):
        folder.mkdir(parents=True, exist_ok=True)
        paths = []
        for policy_id in self.c.policies:
            for tier, name in self.ids(policy_id).items():
                path = folder / f"{name}.md"
                path.write_text(self.write(policy_id, tier, (approvals or {}).get(policy_id)), encoding="utf-8")
                paths.append(path)
        return paths
