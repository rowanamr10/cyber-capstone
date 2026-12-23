"""Step 3.4 - finds obligations of different frameworks that can be impossible to meet together (SRS E03-01).

A different deadline is not a conflict: meeting the shorter one meets both. A conflict is when obeying one clause can
break the other. The engine only raises the alert with both citations. A person decides, never the platform.
"""
import re

from grc.mapping import clause_text, find_duties, time_limits

ABOUT_PEOPLE = re.compile(r"\b(logs?|audit records?|customers?|clients?|users?|consent|transactions?|registration|"
                          r"personal data|employees?)\b", re.I)


def must_erase(r):
    return "erasure" in find_duties(r)


def must_keep(r):
    """A fixed minimum period, for records that can name people. "Keep it for a period you define" can be adapted."""
    return "keep" in time_limits(r) and bool(ABOUT_PEOPLE.search(clause_text(r)))


def must_hand_over(r):
    return "portability" in find_duties(r)


def needs_licence_to_transfer(r):
    return "transfer_abroad" in find_duties(r) and bool(re.search(r"licen[cs]e|permit", clause_text(r), re.I))


RULES = [
    {"name": "erase or keep", "first": must_erase, "second": must_keep,
     "why": "One clause can require deleting a person's data while the other requires keeping records that can contain "
            "that data for a fixed time.",
     "question": "Do these records contain personal data, and does an exception allow keeping them after a deletion request?",
     "options": ["Keep only the records the second clause needs, and remove or mask the identity in them",
                 "Keep them under a documented legal exception, restrict access, and delete them on the day the period ends"],
     "exception": r"erasure does not apply"},
    {"name": "hand over or keep inside the country", "first": must_hand_over, "second": needs_licence_to_transfer,
     "why": "One clause lets a person send their data to another controller, the other forbids sending data abroad "
            "without a licence. Both apply when the other controller is in another country.",
     "question": "Is the receiving controller abroad, and is there a licence for that destination?",
     "options": ["Give the file to the person, who sends it", "Obtain the licence before sending the data directly"],
     "exception": None},
]


def find_conflicts(mapper):
    """Every pair of clauses from two frameworks that fits a rule, with both citations."""
    everything = [r for name in mapper.frameworks for r in mapper.relevant(name)]
    found = []
    for rule in RULES:
        for a in filter(rule["first"], everything):
            for b in filter(rule["second"], everything):
                if a["framework_id"] == b["framework_id"]:
                    continue
                exceptions = [r["req_id"] for r in mapper.frameworks[a["framework_id"]]["requirements"]
                              if rule["exception"] and re.search(rule["exception"], r["text"], re.I)]
                found.append({
                    "a": a["req_id"], "b": b["req_id"], "relation": "conflicting", "rule": rule["name"],
                    "citation_a": cite(a, mapper), "citation_b": cite(b, mapper), "reason": rule["why"],
                    "question": rule["question"], "options": rule["options"], "exceptions_to_check": exceptions})
    return found


def cite(requirement, mapper):
    framework = mapper.frameworks[requirement["framework_id"]]
    return {"clause": f"{framework['name']} {requirement['ref']}", "text": requirement["text"],
            "page": requirement.get("page"), "source": framework["source_url"]}
