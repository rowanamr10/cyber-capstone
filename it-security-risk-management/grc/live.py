"""Step 3.8 - Red findings and Blue incidents change the risk as they arrive (SRS M01-04, M01-05, M10-03, M10-04).

    planned    our estimate in data/risks.json: the controls work as described
    inherent   planned, raised by what was proven: a verified Red finding or an attack that Blue saw
    residual   inherent, lowered by what Blue did about it: a virtual patch, a containment, a clean-up

Evidence only moves the two likelihood inputs (threat and weakness), never the impact. Everything is calculated again from
all the evidence each time, so the order of arrival does not matter and the same message twice changes nothing.
"""
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

from grc.compliance import UUID
from grc.registry import ROOT, schema_problems, write_json
from grc.risk import RiskRegister

STORE = ROOT / "out" / "live.json"
NO_EXERCISE = "00000000-0000-0000-0000-000000000000"  # Blue marks an incident outside any Red exercise with this
STAGES = ("planned", "inherent", "residual")

# The rules, on the 1 to 5 scale of data/risks.json
EASY_EXPLOIT = 5     # proven, and it needs no account, no victim and no special conditions
HARDER_EXPLOIT = 4   # proven, but it needs one of them
SEEN_ATTACK = 4      # Blue saw the attack reach this technique
CLOCK_ERROR = timedelta(minutes=5)  # a message may be this far in the future, because clocks differ a little
REAL_ATTACKER = 5    # threat, when the attack was not one of our own exercises


class Rejected(ValueError):
    """The message does not follow the contract."""


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def exploit_weakness(cvss_vector):
    easy = {"AV:N", "AC:L", "PR:N", "UI:N"} <= set(cvss_vector.split("/"))
    return EASY_EXPLOIT if easy else HARDER_EXPLOIT


def from_sarif(document, received):
    """SARIF 2.1.0 to API-03 records. SARIF has no field for the request and the time, so the record says so."""
    if document.get("version") != "2.1.0" or not isinstance(document.get("runs"), list):
        raise Rejected("not a SARIF 2.1.0 document")
    records = []
    try:
        for run in document["runs"]:
            for result in run.get("results", []):
                p = result.get("properties", {})
                if not p.get("verification_method"):
                    raise Rejected(f"{p.get('finding_id', result.get('ruleId'))}: no verification method, so it is not verified")
                copied = ("finding_id", "exercise_run_id", "target_asset", "stride_category", "mitre_technique_id",
                          "cvss_vector", "chain_steps")
                records.append({**{k: p[k] for k in copied if k in p}, "cwe_id": result.get("ruleId"),
                                "exploit_status": "verified", "timestamp_utc": received,
                                "verified_poc": {"verification_method": p["verification_method"],
                                                 "request": "not in the SARIF file, see the JSON export",
                                                 "evidence": result["message"]["text"]}})
    except (AttributeError, KeyError, TypeError) as error:
        raise Rejected(f"unexpected SARIF structure: {error!r}") from error
    if not records:
        raise Rejected("the SARIF document has no results")
    return records


def _moment(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def version(incident):
    """Which of two messages about one incident is newer: the time since the alert only grows."""
    return _moment(incident["timestamp_utc"]), incident["mttr_sec"]


def same_weakness(finding):
    """Every Red run gives new ids. This recognises the same weakness in a later run."""
    return finding["target_asset"], finding["stride_category"], tuple(
        (s["cwe_id"], s["description"]) for s in finding["chain_steps"])


class LiveRisk:
    def __init__(self, compliance, register, path=None):
        """path: where the evidence is kept. None = only in memory."""
        self.compliance, self.register, self.path = compliance, register, path
        self.findings, self.incidents = compliance.findings, compliance.incidents  # shared, so drift and STRIDE see it too
        self.history, self._lock = [], threading.Lock()
        if path and path.exists():
            self.history = json.loads(path.read_text(encoding="utf-8"))["history"]

    # ---- receiving ----

    def receive_findings(self, message):
        """One API-03 record or a SARIF document. All of it is accepted or none of it."""
        now = utc_now()
        records = from_sarif(message, now) if "runs" in message else [message]
        for r in records:
            self._refuse_bad(r, "finding.schema.json")
        with self._lock:
            return [self._add_finding(r, now) for r in records]

    def receive_incident(self, record):
        self._refuse_bad(record, "incident.schema.json")
        with self._lock:
            index = next((n for n, i in enumerate(self.incidents) if i["incident_id"] == record["incident_id"]), None)
            if index is not None and self.incidents[index] == record:
                return self._answer(record["incident_id"], "already known")
            if index is not None and version(self.incidents[index]) > version(record):
                return self._answer(record["incident_id"], "older than what we know")  # it was delayed on the way
            before = self.scores()
            if index is None:
                self.incidents.append(record)
            else:
                self.incidents[index] = record  # the same incident with a newer status
            return self._changed("Blue", record["incident_id"], "new" if index is None else "updated", record, before,
                                 f"{record['mitre_technique_id']} {record['residual_status'].replace('_', ' ')}", utc_now())

    def _refuse_bad(self, record, schema):
        problems = schema_problems(record, schema)
        if not problems and record["target_asset"] not in self.compliance.registry.assets:
            problems = [f"unknown asset {record['target_asset']}"]
        if not problems and _moment(record["timestamp_utc"]) > datetime.now(timezone.utc) + CLOCK_ERROR:
            problems = ["timestamp_utc is in the future: check the clock of the sender"]
        if problems:
            raise Rejected("; ".join(problems))

    def _add_finding(self, record, now):
        known = {f["finding_id"] for f in self.findings} | {h["id"] for h in self.history}
        if record["finding_id"] in known:
            return self._answer(record["finding_id"], "already known")
        old = [f for f in self.findings if same_weakness(f) == same_weakness(record)
               and f["exercise_run_id"] != record["exercise_run_id"]]
        if any(f["timestamp_utc"] > record["timestamp_utc"] for f in old):
            return self._answer(record["finding_id"], "older than what we know")
        before = self.scores()
        for f in old:
            self.findings.remove(f)  # found again: the new proof replaces the old one, the history keeps both
        self.findings.append(record)
        what = f"{record['cwe_id']} {record['chain_steps'][-1]['description']}"
        return self._changed("Red", record["finding_id"], "found again" if old else "new", record, before, what, now)

    def _answer(self, record_id, status, changes=(), linked=True):
        return {"id": record_id, "status": status, "changes": list(changes), "linked_to_a_risk": linked}

    def _changed(self, team, record_id, status, record, before, what, now):
        after = self.scores()
        changes = [{"risk_id": r, "title": after[r]["title"], "before": before[r]["stages"], "after": after[r]["stages"]}
                   for r in after if before[r]["stages"] != after[r]["stages"]]
        self.history.append({"utc": now, "team": team, "id": record_id, "asset": record["target_asset"], "what": what,
                             "status": status, "changes": changes})
        self._save()
        linked = any(record_id in (e["id"], e["about"]) for r in after.values() for e in r["evidence"])
        return self._answer(record_id, status, changes, linked)

    def _save(self):
        if self.path:
            write_json(self.path, {"findings": self.findings, "incidents": self.incidents, "history": self.history})

    # ---- risk ----

    def _evidence(self, risk):
        """What was proven against this risk, with the weakness and threat it leaves before and after Blue's response."""
        controls = [self.compliance.controls[c] for c in risk["controls"]]
        rows = []
        for f in self.findings:
            weaknesses = {f["cwe_id"], *(s["cwe_id"] for s in f["chain_steps"])}
            if f["target_asset"] in risk["assets"] and any(weaknesses & set(c.get("fails_on_cwe", [])) for c in controls):
                raised = max(risk["weakness"], exploit_weakness(f["cvss_vector"]))
                answer = next((i for i in self.incidents if i["incident_id"] == str(uuid.uuid5(uuid.NAMESPACE_URL, f["finding_id"]))
                               and i["target_asset"] == f["target_asset"]), None)
                blocked = bool(answer) and answer["residual_status"] in ("mitigated", "contained")
                rows.append({"team": "Red", "id": f["finding_id"], "about": answer and answer["incident_id"],
                             "what": f"{f['cwe_id']} on {f['target_asset']}: {f['chain_steps'][-1]['description']}",
                             "now": "blocked by a virtual patch" if blocked else "still open" if answer else "not re-tested yet",
                             "inherent": (risk["threat"], raised),
                             "residual": (risk["threat"], risk["weakness"] if blocked else raised)})
        for i in self.incidents:
            if (i["target_asset"] in risk["assets"] and not UUID.search(i["explanation"])  # an id: the re-test of a finding
                    and any(i["mitre_technique_id"] in c.get("watches_mitre", []) for c in controls)):
                threat = risk["threat"] if i["exercise_run_id"] != NO_EXERCISE else REAL_ATTACKER
                raised, status = max(risk["weakness"], SEEN_ATTACK), i["residual_status"]
                left = {"mitigated": risk["weakness"], "contained": max(risk["weakness"], raised - 1)}.get(status, raised)
                rows.append({"team": "Blue", "id": i["incident_id"], "about": None,
                             "what": f"{i['mitre_technique_id']} on {i['target_asset']}, action {i['containment_action']}",
                             "now": status.replace("_", " "), "inherent": (threat, raised), "residual": (threat, left)})
        return rows

    def scores(self, method_id="NIST"):
        """Every risk in the three stages: the result and level of the method, and our own score out of 100."""
        rows = {}
        for risk_id, risk in self.register.risks.items():
            evidence, stages = self._evidence(risk), {}
            for stage in STAGES:
                pairs = [(risk["threat"], risk["weakness"])] + [e[stage] for e in evidence if stage != "planned"]
                # the worst open problem decides, so ten small ones never add up to a big one
                now = risk | {"threat": max(t for t, _ in pairs), "weakness": max(w for _, w in pairs)}
                scorer = RiskRegister([now], self.register.methods)
                chosen, ours = scorer.score(risk_id, method_id), scorer.score(risk_id, "CUSTOM")
                stages[stage] = {"threat": now["threat"], "weakness": now["weakness"], "result": chosen["result"],
                                 "level": chosen["level"], "score": ours["result"]}
            rows[risk_id] = {"risk_id": risk_id, "title": risk["title"], "owner": risk["owner"], "method_id": method_id,
                             "stages": stages,
                             "evidence": [{k: e[k] for k in ("team", "id", "about", "what", "now")} for e in evidence]}
        return rows


def stored_evidence(path=STORE):
    """What earlier runs of the server received. Empty at the first start."""
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    return {"findings": data.get("findings", []), "incidents": data.get("incidents", [])}


def cli_evidence(path=STORE):
    """For the command line: what the server received, or our samples while it has received nothing."""
    evidence = stored_evidence(path)
    if any(evidence.values()):
        return evidence, f"received by the server ({path.relative_to(ROOT)})"
    return {}, "samples from our lab runs (the server has received nothing yet)"
