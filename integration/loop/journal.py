"""One line for every step of the loop: when, which system, what, and how far the statement can be trusted (M01-06, E07-01)."""
import json
from datetime import datetime, timezone

BASES = ("api", "rule", "tested", "ai", "person")
# api     data that one system gave to another
# rule    decided by fixed code
# tested  proven by a test that really ran
# ai      written or chosen by an LLM
# person  approved or refused by a human


class Journal:
    def __init__(self, path, run_id, show=print):
        self.path, self.run_id, self.show, self.rows = path, run_id, show, []

    def add(self, system, what, basis, **ids):
        """ids: finding_id, incident_id, action_id, risk_id, asset, by ... whatever links this step to a record."""
        if basis not in BASES:
            raise ValueError(f"basis must be one of {', '.join(BASES)}")
        now = datetime.now(timezone.utc)
        row = {"utc": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"), "system": system, "what": what,
               "basis": basis, "exercise_run_id": self.run_id, **ids}
        self.rows.append(row)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        self.show(f"  {row['utc'][11:23]}  {system:<5} [{basis:<6}] {what}")
