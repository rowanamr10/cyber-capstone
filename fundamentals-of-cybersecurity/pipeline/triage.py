"""Step 2.7 - alert triage (SRS M06-04): many alerts -> few incidents, each with a short brief.

1. group_incidents : alerts about the same activity become one incident (less alert fatigue).
2. severity        : from the GRC asset criticality (API-01), chain length and confidence. Code only.
3. retrieve        : finds the matching ATT&CK playbook entries (the "R" in RAG).
4. brief           : a template brief that always works; optionally an LLM writes the summary.
5. check_brief     : rejects an LLM summary that cites events or techniques that are not in the evidence.

The LLM never chooses severity or the containment action. It only writes text.
"""
import json
import re
import uuid
from datetime import datetime
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT.parent / "shared" / "mock" / "assets.json"
PLAYBOOKS = json.loads((ROOT / "knowledge" / "attack_playbooks.json").read_text(encoding="utf-8"))
BY_ID = {p["id"]: p for p in PLAYBOOKS}

MERGE_GAP_S = 300  # alerts on one host closer than this belong to one incident
SEVERITY = {1: "low", 2: "medium", 3: "high", 4: "critical"}
TIER_SCORE = {1: 4, 2: 3, 3: 2, 4: 1}  # GRC tier 1 = most critical asset
_EVENT_ID = re.compile(r"evt-\d+")
_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


def load_tiers(path=ASSETS):
    return {a["asset_id"]: a["criticality_tier"] for a in json.loads(Path(path).read_text(encoding="utf-8"))}


def _time(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")


def _related(group, alert):
    if group["evidence"] & set(alert["evidence_event_ids"]):
        return True
    same_source = not alert["src_ip"] or not group["sources"] or alert["src_ip"] in group["sources"]
    gap = (_time(alert["first_seen_utc"]) - _time(group["last"])).total_seconds()
    return alert["host_id"] == group["host"] and same_source and gap <= MERGE_GAP_S


def group_incidents(alerts, tiers):
    """Rule and ML alerts -> incidents, most severe first."""
    groups = []
    for alert in sorted(alerts, key=lambda a: (a["first_seen_utc"], a["timestamp_utc"])):
        new = {"host": alert["host_id"], "evidence": set(alert["evidence_event_ids"]), "alerts": [alert],
               "sources": {alert["src_ip"]} - {None}, "first": alert["first_seen_utc"], "last": alert["timestamp_utc"]}
        for old in [g for g in groups if _related(g, alert)]:
            new["host"] = old["host"]
            new["evidence"] |= old["evidence"]
            new["alerts"] = old["alerts"] + new["alerts"]
            new["sources"] |= old["sources"]
            new["first"] = min(new["first"], old["first"])
            new["last"] = max(new["last"], old["last"])
            groups.remove(old)
        groups.append(new)
    incidents = [_incident(g, tiers) for g in groups]
    return sorted(incidents, key=lambda i: (-i["severity_score"], i["first_seen_utc"]))


def _incident(group, tiers):
    # Confident = a rule fired, or the Random Forest is sure. Otherwise a human has to confirm it.
    sure = [a for a in group["alerts"] if a["source"] == "rule" or a.get("confidence") == "high"]
    techniques = []
    for a in sorted(sure or group["alerts"], key=lambda a: a["first_seen_utc"]):
        if a["mitre_technique_id"] and a["mitre_technique_id"] not in techniques:
            techniques.append(a["mitre_technique_id"])
    tier = tiers.get(group["host"])
    # An unconfirmed anomaly drops two levels, so it never outranks a confirmed attack on a similar asset.
    score = TIER_SCORE.get(tier, 2) + (len(techniques) > 1 and bool(sure)) - (0 if sure else 2)
    score = max(1, min(4, score))
    evidence = sorted(group["evidence"])
    return {
        "incident_id": str(uuid.uuid5(uuid.NAMESPACE_URL, ",".join(evidence))),
        "target_asset": group["host"], "criticality_tier": tier,
        "src_ips": sorted(group["sources"]),
        "first_seen_utc": group["first"], "last_seen_utc": group["last"],
        # When the first confirmed alert was raised (an alert is raised at its last evidence event).
        "detected_utc": min(a["timestamp_utc"] for a in sure or group["alerts"]),
        "techniques": techniques, "multi_stage": len(techniques) > 1,
        "stages": [_stage(t, sure) for t in techniques] if sure else [],  # what SOAR may act on
        "confidence": "high" if sure else "low",
        "severity": SEVERITY[score], "severity_score": score,
        "evidence_event_ids": evidence,
        "alert_rule_ids": sorted({a["rule_id"] for a in group["alerts"]}),
        "reasons": [a["explanation"] for a in (sure or group["alerts"])],
    }


def _stage(technique, alerts):
    """Who did this stage (attacker addresses, accounts) and why we believe it, from its confirmed alerts."""
    own = [a for a in alerts if a["mitre_technique_id"] == technique]
    return {"technique": technique,
            "src_ips": sorted({a["src_ip"] for a in own if a.get("src_ip")}),
            "users": sorted({a["user"] for a in own if a.get("user")}),
            "why": [a["explanation"] for a in own],
            "evidence": sorted({e for a in own for e in a["evidence_event_ids"]})}


_VECTORIZER = TfidfVectorizer(token_pattern=r"[A-Za-z0-9_.]{2,}")
_MATRIX = _VECTORIZER.fit_transform(
    [f"{p['id']} {p['name']} {p['description']} {p['keywords']}" for p in PLAYBOOKS])


def retrieve(incident, k=3):
    """Playbook entries for this incident: its own techniques first, then the closest by text."""
    scores = cosine_similarity(_VECTORIZER.transform([" ".join(incident["reasons"])]), _MATRIX)[0]
    ranked = [PLAYBOOKS[i]["id"] for i in scores.argsort()[::-1] if scores[i] > 0]
    ids = [t for t in incident["techniques"] if t in BY_ID]
    ids += [t for t in ranked if t not in ids][:max(0, k - len(ids))]
    return [BY_ID[t] for t in ids]


def template_brief(incident):
    """Deterministic brief. Works with no LLM and no network."""
    entries = retrieve(incident)
    # Respond to how far the attacker got: the action comes from the last stage of the chain.
    main = BY_ID.get(incident["techniques"][-1]) if incident["techniques"] else (entries[0] if entries else None)
    chain = [BY_ID[t]["name"] for t in incident["techniques"] if t in BY_ID]
    cited = incident["evidence_event_ids"][:5]
    more = len(incident["evidence_event_ids"]) - len(cited)
    title = " then ".join(chain) if chain else "Unusual activity"
    if incident["confidence"] == "low":
        title = f"Unconfirmed, possible {title}"
    summary = (f"{title} on {incident['target_asset']} from {', '.join(incident['src_ips']) or 'an unknown source'} "
               f"between {incident['first_seen_utc']} and {incident['last_seen_utc']}. "
               f"Severity {incident['severity']} (asset tier {incident['criticality_tier'] or 'unknown'}, "
               f"{incident['confidence']} confidence). Evidence: {', '.join(cited)}"
               f"{f' and {more} more' if more > 0 else ''}.")
    steps = []
    for technique in incident["techniques"] or ([main["id"]] if main else []):
        steps += [s for s in BY_ID.get(technique, {}).get("steps", []) if s not in steps]
    return {"title": title, "summary": summary, "cited_event_ids": cited,
            "mitre_technique_ids": incident["techniques"],
            "recommended_action": main["containment"] if main and incident["confidence"] == "high" else "none",
            "recommended_steps": steps or ["Ask an analyst to review the evidence"],
            "generated_by": "template"}


def check_brief(summary, cited_event_ids, technique_ids, incident):
    """Problems found in an LLM answer. Empty list = it only talks about real evidence."""
    problems = []
    real = set(incident["evidence_event_ids"])
    fake = (set(_EVENT_ID.findall(summary)) | set(cited_event_ids)) - real
    if fake:
        problems.append(f"cites events that are not in the evidence: {', '.join(sorted(fake))}")
    if not cited_event_ids:
        problems.append("cites no evidence")
    allowed = {p["id"] for p in retrieve(incident)} | set(incident["techniques"])
    unknown = (set(_TECHNIQUE.findall(summary)) | set(technique_ids)) - allowed
    if unknown:
        problems.append(f"names techniques that are not supported: {', '.join(sorted(unknown))}")
    return problems


def brief(incident, events_by_id, llm=None):
    """Template brief; if an LLM is given and its answer passes the check, use its summary."""
    result = template_brief(incident)
    if llm is None:
        return result
    answer, error = llm(incident, [events_by_id[i] for i in incident["evidence_event_ids"]], retrieve(incident))
    if answer:
        problems = check_brief(answer["summary"], answer["cited_event_ids"], answer["mitre_technique_ids"], incident)
        if not problems:
            result.update(summary=answer["summary"], cited_event_ids=answer["cited_event_ids"], generated_by="llm")
            return result
        error = "; ".join(problems)
    result["llm_rejected"] = error
    return result
