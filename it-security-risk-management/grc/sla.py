"""Step 3.10 - reads a supplier contract (SLA) and flags terms that protect nobody (SRS M12-02).

Rules, no AI: every flag names the sentence, the reason and a better wording. A flag means that a lawyer should look, not
that the term is illegal. A rule can miss a vague term that is written in an unusual way.
"""
import re

from grc.ingest import read_pdf

HOURS_PER_PERIOD = {"month": 730, "quarter": 2190, "year": 8760}

# id, pattern, reason, better wording
VAGUE = [
    ("effort", r"\b(?:(?:commercially )?reasonable|best|good faith) (?:efforts?|endeavou?rs?)\b", "an effort is not a result, so it cannot be broken",
     "The supplier shall ... within <number> hours."),
    ("no number", r"\b(?:as soon as (?:reasonably )?possible|promptly|timely|without undue delay|in due course|quickly)\b", "no number, so nobody can prove a delay",
     "... within <number> minutes or hours."),
    ("only a wish", r"\b(?:aims?|strives?|intends?|endeavou?rs?|targets?|expects?) to\b", "a wish, not a duty", "The supplier shall ..."),
    ("escape word", r"\b(?:where (?:possible|practicable)|if feasible|normally|generally|typically|substantially|from time to time)\b",
     "leaves the supplier free to do less", "Delete the word, or list the exact exceptions."),
    ("supplier decides", r"\b(?:sole|absolute|own) discretion\b", "the supplier decides alone whether you get anything",
     "The credit is due automatically when the target is missed."),
    ("one side changes it", r"\bmay (?:change|modify|amend|update|revise) (?:this|these|the) (?:agreement|terms|sla|service levels?)\b",
     "the supplier can lower the promise later", "Changes need the written consent of both parties."),
    ("you must ask", r"\bcredits?\b[^.]*\b(?:on|upon|after|by) (?:written )?(?:request|claim)|\bmust (?:request|claim)[^.]*\bcredit", "a credit that nobody claims is lost",
     "The credit is applied to the next invoice automatically."),
    ("only a credit", r"\b(?:sole|only|exclusive) (?:and exclusive )?remed(?:y|ies)\b", "a small credit replaces every other right, also after a disaster",
     "Credits do not limit the right to damages or to end the contract."),
]
SUBJECTS = [
    ("uptime", r"\b\d{2,3}(?:\.\d+)? ?%", "a guaranteed uptime in percent"),
    ("penalty", r"\b(?:credit|penalt|refund|liquidated damages)", "a consequence when the promise is broken"),
    ("restore time", r"\b(?:restor|resolv|repair|fix|recover)\w*\b[^.]*\bwithin (?:\w+ )?\d+", "a time to restore the service, not only to answer"),
    ("breach notice", r"\b(?:breach|security incident)\b[^.]*\bwithin (?:\w+ )?\d+", "a time to tell us about a data breach (we have 72 hours ourselves)"),
    ("data return", r"\b(?:return|export|delet)\w*\b[^.]*\bdata\b", "return and deletion of our data at the end"),
    ("audit", r"\baudit", "the right to audit, or independent reports"),
]


def sentences(lines):
    """[(page, sentence)] A sentence can run over several lines and pages."""
    text, starts = "", []
    for page, line in lines:
        starts.append((len(text), page))
        text += line + " "
    found, position = [], 0
    for part in re.split(r"(?<=[.;:])\s+(?=[A-Z(\d])", text):
        page = [p for start, p in starts if start <= position][-1]
        found.append((page, " ".join(part.split())))
        position += len(part) + 1
    return [(p, s) for p, s in found if len(s) > 8]


def audit_sla(data, asset=None):
    """data: a PDF or a text file as bytes. asset: compare the allowed downtime with its MTD."""
    if data.startswith(b"%PDF"):
        lines = read_pdf(data)
    else:
        try:
            lines = [(1, line) for line in data.decode("utf-8").splitlines()]
        except UnicodeDecodeError as error:
            raise ValueError("this is neither a PDF nor a text file") from error
    parts = sentences(lines) if lines else []
    if not parts:
        raise ValueError("the file has no sentences")
    flags = [{"page": page, "sentence": s, "problem": name, "words": m[0], "why": why, "better": better}
             for page, s in parts for name, pattern, why, better in VAGUE if (m := re.search(pattern, s, re.I))]
    uptime = []
    for page, s in parts:
        if not re.search(r"\b(?:uptime|availab)", s, re.I):
            continue
        for percent in re.findall(r"\b(\d{2,3}(?:\.\d+)?) ?%", s):
            period = re.search(r"\b(month|quarter|year)|\bannual", s, re.I)
            if not period:
                flags.append({"page": page, "sentence": s, "problem": "no period", "words": f"{percent}%",
                              "why": "without a period nobody can calculate the allowed downtime", "better": f"{percent}% in each calendar month."})
                continue
            name = (period[1] or "year").lower()
            minutes = round((100 - float(percent)) / 100 * HOURS_PER_PERIOD[name] * 60)
            fits = None if asset is None else minutes <= asset["mtd_minutes"]
            uptime.append({"page": page, "percent": float(percent), "period": name, "allowed_downtime_minutes": minutes, "fits_mtd": fits})
    whole = " ".join(s for _, s in parts)
    missing = [{"subject": name, "should_have": what} for name, pattern, what in SUBJECTS if not re.search(pattern, whole, re.I)]
    return {"flags": sorted(flags, key=lambda f: f["page"]), "uptime": uptime, "missing": missing,
            "verdict": "a person should renegotiate it" if flags or missing or any(u["fits_mtd"] is False for u in uptime)
            else "no problem found by the rules"}
