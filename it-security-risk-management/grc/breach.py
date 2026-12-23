"""Step 3.10 - the clock after a personal data breach, and who does what (SRS M12-03).

The clock starts when we become AWARE of the breach, not when it happened. The time limits are read from the clauses in the
knowledge base, so they stay the same everywhere in the platform. Nothing is sent by the platform: it counts the time and
writes a draft, a person decides and sends.
"""
import json
import threading
from datetime import datetime, timedelta, timezone

from grc.mapping import time_limits
from grc.registry import write_json
from grc.signoff import FOLDER

AUTHORITY = {"GDPR": "GDPR:Art. 33(1)", "PDPL": "PDPL:Art. 7(1)"}
PEOPLE = {"GDPR": "GDPR:Art. 34(1)", "PDPL": "PDPL:Art. 7(2)"}
WEEKEND = (4, 5)  # Friday and Saturday in Egypt. Public holidays are not known to the platform


def parse_utc(text):
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as error:
        raise ValueError("a time must be UTC and look like 2026-12-24T08:00:00Z") from error


def to_text(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def add_working_days(moment, days):
    while days:
        moment += timedelta(days=1)
        days -= moment.weekday() not in WEEKEND
    return moment


def words(delta):
    minutes = int(abs(delta.total_seconds()) // 60)
    return f"{minutes // 60} h {minutes % 60} min"


class Breaches:
    def __init__(self, compliance, continuity, folder=FOLDER):
        self.compliance, self.data = compliance, continuity.data
        self.assets, self.people = compliance.registry.assets, compliance.registry.people
        self.path, self._lock = folder / "breaches.json", threading.Lock()

    def all(self):
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else []

    def get(self, breach_id):
        found = next((b for b in self.all() if b["breach_id"] == breach_id), None)
        if not found:
            raise ValueError(f"unknown breach {breach_id}")
        return found

    # ---- recording ----

    def open(self, asset_id, what, by, aware=None, people_affected=None, high_risk=True, now=None):
        """high_risk: could people be seriously harmed? When in doubt, yes."""
        now = now or datetime.now(timezone.utc)
        if asset_id not in self.assets:
            raise ValueError(f"unknown asset {asset_id}")
        if "personal" not in self.assets[asset_id]["data"]:
            raise ValueError(f"{asset_id} holds no personal data in the registry, so this is an incident and not a personal data breach")
        if by not in self.people:
            raise ValueError(f"unknown person {by}")
        if not what.strip():
            raise ValueError("say what happened")
        start = parse_utc(aware) if aware else now
        if start > now:
            raise ValueError("the time we became aware cannot be in the future")
        if people_affected is not None and people_affected < 0:
            raise ValueError("the number of people cannot be negative")
        marked = [law for law in AUTHORITY if asset_id in self.compliance.assets_for(law)]
        with self._lock:
            rows = self.all()
            row = {"breach_id": f"B-{len(rows) + 1:04}", "asset": asset_id, "what": what.strip(), "aware_utc": to_text(start),
                   "opened_by": by, "people_affected": people_affected, "high_risk": high_risk,
                   "laws": marked or list(AUTHORITY),  # personal data without a marked law: count for both, to be safe
                   "law_to_check": not marked, "sent": {}}
            write_json(self.path, [*rows, row])
        return row

    def mark_sent(self, breach_id, clause, by, at=None, now=None):
        now = now or datetime.now(timezone.utc)
        if self.people.get(by, {}).get("role") not in ("compliance_officer", "ciso"):
            raise PermissionError("only the compliance officer or the CISO confirms that a notice was sent")
        with self._lock:
            rows = self.all()
            row = next((b for b in rows if b["breach_id"] == breach_id), None)
            if not row:
                raise ValueError(f"unknown breach {breach_id}")
            if clause not in {n["clause"] for n in self.clock(row, now)}:
                raise ValueError(f"{clause} is not one of the notices of {breach_id}")
            if clause in row["sent"]:
                raise ValueError(f"{clause} was already sent on {row['sent'][clause]['utc']}")
            sent = parse_utc(at) if at else now
            if not parse_utc(row["aware_utc"]) <= sent <= now:
                raise ValueError("the notice was sent after we became aware, and not in the future")
            row["sent"][clause] = {"utc": to_text(sent), "by": by}
            write_json(self.path, rows)
        return row

    # ---- the clock ----

    def clock(self, breach, now=None):
        """Every notice with its deadline and what is left of it."""
        now, aware, rows = now or datetime.now(timezone.utc), parse_utc(breach["aware_utc"]), []
        for law in breach["laws"]:
            for who, clause in (("authority", AUTHORITY[law]), ("affected people", PEOPLE[law])):
                if law == "GDPR" and who == "affected people" and not breach["high_risk"]:
                    continue  # GDPR asks for this one only when the risk for people is high
                hours, text = time_limits(self.compliance.mapper.requirement(clause))["act"]
                start, note = aware, ""
                if clause == PEOPLE["PDPL"]:  # counts from the notice to the Center
                    told = breach["sent"].get(AUTHORITY["PDPL"])
                    start = parse_utc(told["utc"]) if told else None
                    note = "starts when the Center is told"
                if hours is None or start is None:
                    deadline = None
                else:
                    deadline = add_working_days(start, hours // 24) if "working" in text else start + timedelta(hours=hours)
                sent = breach["sent"].get(clause)
                if sent:
                    late = deadline and parse_utc(sent["utc"]) > deadline
                    status, left = ("SENT LATE" if late else "SENT"), f"on {sent['utc']}"
                elif deadline:
                    status, left = ("OVERDUE" if now > deadline else "RUNNING"), words(deadline - now)
                else:
                    status, left = ("WAITING", note) if start is None else ("NOW", text)
                rows.append({"clause": clause, "law": law, "to": who, "limit": text, "note": note,
                             "deadline_utc": to_text(deadline) if deadline else None, "status": status, "left": left})
        return rows

    # ---- people and draft ----

    def severity(self, asset_id, serious=False):
        tier = self.assets[asset_id]["criticality_tier"]
        return "high" if serious or tier == 1 else "medium" if tier == 2 else "low"

    def call_list(self, asset_id, start, serious=False):
        """Who is called, by when, to do what. start: a datetime"""
        times = self.data["escalation"][self.severity(asset_id, serious)]
        return [{**r, "name": self.people[r["person"]]["name"], "call_before_utc": to_text(start + timedelta(minutes=times[r["role"]]))}
                for r in sorted(self.data["csirt"], key=lambda r: times.get(r["role"], 0)) if r["role"] in times]

    def draft(self, breach, now=None):
        """A notice with the facts we have. What we do not know is marked, never invented."""
        contact = next(p["name"] for p in self.people.values() if p["role"] == "compliance_officer")
        lines = [f"# DRAFT: personal data breach notice {breach['breach_id']}", "",
                 "Not sent. The compliance officer checks it, fills the marked places and sends it.", "",
                 "## 1. What happened", "", breach["what"], "", f"- System: {self.assets[breach['asset']]['name']}",
                 f"- We became aware: {breach['aware_utc']}", "- When it started: [fill in]", "",
                 "## 2. Which data and how many people", "", f"- Kinds of data: {', '.join(self.assets[breach['asset']]['data'])} [make it exact]",
                 f"- People affected: {'[fill in, about]' if breach['people_affected'] is None else 'about ' + str(breach['people_affected'])}", "",
                 "## 3. Possible consequences", "", "[fill in: for example fraud, unwanted messages, loss of control over the data]", "",
                 "## 4. What we did and will do", "", "[fill in: containment, fix, help for the affected people]", "",
                 "## 5. Contact", "", f"{contact}, [phone and e-mail]", "", "## Deadlines", ""]
        lines += [f"- {n['clause']} to the {n['to']}: {n['limit']}" + (f", before {n['deadline_utc']}" if n["deadline_utc"] else "")
                  for n in self.clock(breach, now)]
        if breach["law_to_check"]:
            lines += ["", "The registry marks no privacy law for this system although it holds personal data. A lawyer must check which law applies."]
        lines += ["", "If some facts are missing at the deadline, send the notice anyway and complete it later (GDPR).",
                  "If national security is concerned, tell the Egyptian Center immediately, not after 72 hours."]
        return "\n".join(lines) + "\n"
