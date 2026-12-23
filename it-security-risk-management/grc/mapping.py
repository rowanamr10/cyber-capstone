"""Step 3.4 - maps requirements of different frameworks to each other (SRS M09-01) and explains why (M09-02).

Similar wording is never the reason. Each clause is broken into the duties it contains (data/duties.json), and the
duties, deadlines, scope, exceptions and responsible roles of two clauses are compared:

    no duty in common                          none (nothing at all in the other framework: framework-specific)
    the same, nobody adds anything             equivalent
    one side adds something                    partial      (one clause contains the other)
    both sides add something                   overlapping  (meeting one is not enough for the other)

Every result is a proposal until a person confirms it.
"""
import json
import re

from grc.ingest import who_must_act
from grc.registry import ROOT

DUTIES = json.loads((ROOT / "data" / "duties.json").read_text(encoding="utf-8"))["duties"]
NAMES = {"equivalent": "Equivalent", "partial": "Partially overlapping", "overlapping": "Overlapping", "none": "No relation"}
ORDER = list(NAMES)
EVERYTHING = "all information"
HOURS = {"hour": 1, "day": 24, "week": 168, "month": 730, "year": 8760}
COUNT = dict(zip("one two three four five six seven ten twelve".split(), (1, 2, 3, 4, 5, 6, 7, 10, 12)))
EXCEPTION = re.compile(r"\b(?:unless|except(?: those)?|in the cases listed|when it is likely)\b[^.;]*", re.I)


def clause_text(requirement):
    """What the clause itself demands. For an uploaded list item: the item, not the introduction all items share."""
    if "focus" in requirement:
        return " ".join(f"{o['actor']} {o['action']} {o['object']}" for o in requirement["obligations"])
    return f"{requirement['title']}. {requirement['text']}"


def find_duties(requirement):
    """duty id -> the words in the clause that show it"""
    text, found = clause_text(requirement), {}
    for duty in DUTIES:
        matches = [re.search(pattern, text, re.I) for pattern in duty["find"]]
        if all(matches):
            end = re.match(r"\w*", text[matches[0].end():]).end()  # finish the last word
            found[duty["id"]] = text[matches[0].start():matches[0].end() + end]
    return found


def time_limits(requirement):
    """kind -> (hours, words). act = react within, repeat = do every, keep = retain for at least"""
    limits = {}
    for words in (d for o in requirement["obligations"] for d in o["deadlines"]):
        m = re.search(r"(\w+) (?:working |calendar |business )?(hour|day|week|month|year)", words)
        number = COUNT.get(m[1]) or (int(m[1]) if m[1].isdigit() else None) if m else None
        if re.search(r"every|daily|once a day", words):
            kind, hours = "repeat", number * HOURS[m[2]] if number and "once" not in words else 24
        elif re.search(r"within|not? later|at the latest", words):
            kind, hours = "act", number * HOURS[m[2]] if number else None
        elif number:
            kind, hours = "keep", number * HOURS[m[2]]
        else:
            kind, hours = "act", None  # "without undue delay" has no number: a number is stricter
        old = limits.get(kind, (None, ""))[0]
        if kind not in limits or hours and (not old or (hours > old if kind == "keep" else hours < old)):
            limits[kind] = (hours, words)
    return limits


def _stricter(a, b):
    """What a demands about time that b does not already demand."""
    extra, theirs = [], time_limits(b)
    for kind, (hours, words) in time_limits(a).items():
        other, _ = theirs.get(kind, (None, ""))
        if kind not in theirs or hours and (not other or (hours > other if kind == "keep" else hours < other)):
            extra.append(f"time: {words}")
    return extra


def roles(requirement):
    actors = " ".join(o["actor"].lower() for o in requirement["obligations"])
    return {role for role in ("controller", "processor") if role in actors}


def _adds(a, b, duties_a, duties_b, scope_a, scope_b):
    """Everything clause a demands and clause b does not."""
    labels = {d["id"]: d["label"] for d in DUTIES}
    extra = [labels[d] for d in duties_a if d not in duties_b] + _stricter(a, b)
    if roles(a) and roles(b):
        extra += [f"also binds the {role}" for role in sorted(roles(a) - roles(b))]
    exception = EXCEPTION.search(clause_text(b))
    if exception and not EXCEPTION.search(clause_text(a)):
        extra.append(f'no exception (the other side has: "{exception.group(0).strip()}")')
    if scope_a != scope_b and scope_b != EVERYTHING:
        extra.append(f"scope: {scope_a}, not only {scope_b}" if scope_a == EVERYTHING else f"scope: {scope_a}")
    return extra


def compare(a, b, scope_a=EVERYTHING, scope_b=EVERYTHING):
    """The relation between two requirements, with the evidence for it."""
    duties_a, duties_b = find_duties(a), find_duties(b)
    shared = [d for d in DUTIES if d["id"] in duties_a and d["id"] in duties_b]
    result = {"a": a["req_id"], "b": b["req_id"], "shared": [], "only_a": [], "only_b": []}
    if not any(not d.get("detail") for d in shared):
        return {**result, "relation": "none", "reason": "The two clauses have no duty in common."}
    result["shared"] = [{"duty": d["label"], "words_a": duties_a[d["id"]], "words_b": duties_b[d["id"]]} for d in shared]
    result["only_a"] = _adds(a, b, duties_a, duties_b, scope_a, scope_b)
    result["only_b"] = _adds(b, a, duties_b, duties_a, scope_b, scope_a)
    only_a, only_b = result["only_a"], result["only_b"]
    both = " and ".join(d["label"] for d in shared)
    if only_a and only_b:
        relation, reason = "overlapping", "Each side adds something, so meeting one is not enough for the other."
    elif only_a or only_b:
        big, small = (a, b) if only_a else (b, a)
        relation = "partial"
        reason = f"{big['req_id']} demands everything the engine sees in {small['req_id']}, and more."
    else:
        relation, reason = "equivalent", "Neither side adds anything that the engine can see."
    if "notify_authority" in duties_a and "notify_authority" in duties_b:
        reason += " Each law can name its own authority: check whether two notices are needed."
    unclear = [r["req_id"] for r in (a, b) if who_must_act(r) == "unclear"]
    if unclear:
        reason += f" It is unclear who must act in {', '.join(unclear)}."
    return {**result, "relation": relation, "reason": f"Both require: {both}. {reason}"}


class Mapper:
    def __init__(self, frameworks, index=None):
        """index: the search index, only used to suggest pairs for a person when no common duty is known."""
        self.frameworks, self.index = frameworks, index

    def requirement(self, req_id):
        framework = self.frameworks.get(req_id.partition(":")[0], {"requirements": []})
        for r in framework["requirements"]:
            if r["req_id"] == req_id:
                return r
        raise KeyError(f"unknown requirement {req_id}")

    def scope(self, requirement):
        return self.frameworks[requirement["framework_id"]].get("scope", EVERYTHING)

    def relevant(self, framework_id):
        """A duty of a ministry or of the Commission is not a task for the company."""
        return [r for r in self.frameworks[framework_id]["requirements"]
                if self.frameworks[framework_id]["kind"] != "uploaded" or who_must_act(r) == "organization"]

    def unclear(self, framework_id):
        """Clauses of an uploaded law left out because a person must first say who has to act."""
        return [r["req_id"] for r in self.frameworks[framework_id]["requirements"]
                if self.frameworks[framework_id]["kind"] == "uploaded" and who_must_act(r) == "unclear"]

    def pair(self, id_a, id_b):
        a, b = self.requirement(id_a), self.requirement(id_b)
        return compare(a, b, self.scope(a), self.scope(b))

    def _closest(self, requirement, others, top=3):
        """The closest clauses in meaning. Not a mapping: only where a person should look first."""
        if self.index is None or self.index.vectors is None:
            return []
        row = {r["req_id"]: i for i, r in enumerate(self.index.requirements)}
        mine = self.index.vectors[row[requirement["req_id"]]]
        scores = sorted(((float(mine @ self.index.vectors[row[o["req_id"]]]), o["req_id"]) for o in others), reverse=True)
        return [{"req_id": req_id, "similarity": round(score, 2)} for score, req_id in scores[:top]]

    def map(self, source, target):
        """Many-to-many: each requirement of source with all its counterparts in target."""
        others, rows = self.relevant(target), []
        for a in self.relevant(source):
            matches = [compare(a, b, self.scope(a), self.scope(b)) for b in others]
            matches = sorted((m for m in matches if m["relation"] != "none"),
                             key=lambda m: (ORDER.index(m["relation"]), -len(m["shared"])))
            row = {"req_id": a["req_id"], "title": a["title"], "matches": matches, "framework_specific": not matches}
            if not matches:
                row["check_by_hand"] = self._closest(a, others)
            rows.append(row)
        return rows
