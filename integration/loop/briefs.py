"""Incident summaries by an LLM that may be slow, away or wrong (SRS E06-01).

The incident never waits for the LLM: the fixed template is used at once, and the question is kept to be asked again later.
An answer that names evidence which does not exist is refused by the check of Blue (pipeline/triage.py), and not asked again.
"""
from pipeline.triage import brief, retrieve


class Briefs:
    def __init__(self, ask=None):
        """ask(incident, events, playbooks) -> (answer, None) or (None, why). None: work without an LLM."""
        self.ask, self.waiting = ask, {}

    def write(self, incident, events_by_id):
        if not self.ask:
            return brief(incident, events_by_id)
        events = [events_by_id[i] for i in incident["evidence_event_ids"]]
        answer = self.ask(incident, events, retrieve(incident))
        if answer[0] is None:
            self.waiting[incident["incident_id"]] = incident, events_by_id
        else:
            self.waiting.pop(incident["incident_id"], None)
        return brief(incident, events_by_id, lambda *_: answer)

    def retry(self):
        """Ask again for everything that waits. Returns the new briefs by incident id."""
        return {key: self.write(*question) for key, question in list(self.waiting.items())}
