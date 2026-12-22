"""Step 2.10 - real-time mode: detect and contain while the attack is still happening.

The same rules, models and SOAR policy as the batch pipeline, run every few seconds on the last
WINDOW_S seconds of events. Only confirmed alerts act. SOAR never repeats an action it already took.
"""
from datetime import datetime, timedelta

from pipeline.ml import ml_alerts
from pipeline.rules import run_rules
from pipeline.triage import group_incidents

WINDOW_S = 300


def event_time(event):
    return datetime.strptime(event["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ")


class LiveResponder:
    def __init__(self, detector, tiers, soar):
        self.detector, self.tiers, self.soar = detector, tiers, soar
        self.seen = set()

    def step(self, events):
        """events = everything received so far, in time order. Returns (new alerts, new actions)."""
        if not events:
            return [], []
        cut = event_time(events[-1]) - timedelta(seconds=WINDOW_S)
        recent = [e for e in events if event_time(e) >= cut]
        alerts = run_rules(recent) + ml_alerts(self.detector, recent)
        confirmed = [a for a in alerts if a["source"] == "rule" or a.get("confidence") == "high"]
        new = []
        for alert in confirmed:
            key = (alert["mitre_technique_id"], alert["src_ip"] or alert["host_id"])
            if alert["mitre_technique_id"] and key not in self.seen:
                self.seen.add(key)
                new.append(alert)
        before = len(self.soar.actions)
        self.soar.respond(group_incidents(confirmed, self.tiers))
        return new, self.soar.actions[before:]
