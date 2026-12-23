"""Step 3.4 - what people decided about the proposed mappings and conflicts. Stored in out/reviews.json."""
import hashlib
import json
from datetime import datetime, timezone

from grc.registry import ROOT

REVIEWS = ROOT / "out" / "reviews.json"
DECISIONS = ("confirmed", "rejected")


class Reviews:
    def __init__(self, mapper, path=REVIEWS):
        self.mapper, self.path = mapper, path

    def _all(self):
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _texts(self, a, b):
        """Fingerprint of both clauses: a decision about an old text says nothing about a new one."""
        texts = sorted(f"{i}: {self.mapper.requirement(i)['text']}" for i in (a, b))
        return hashlib.sha256("\n".join(texts).encode()).hexdigest()[:16]

    def decide(self, a, b, decision, by, note):
        if decision not in DECISIONS:
            raise ValueError(f"the decision must be one of: {', '.join(DECISIONS)}")
        if not by.strip() or not note.strip():
            raise ValueError("a decision needs the reviewer's name and a reason")
        review = {"decision": decision, "by": by.strip(), "note": note.strip(), "texts": self._texts(a, b),
                  "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        reviews = self._all() | {" | ".join(sorted((a, b))): review}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(reviews, indent=1, ensure_ascii=False), encoding="utf-8")
        return review

    def apply(self, results):
        """Adds status and review to mappings or conflicts."""
        reviews = self._all()
        for r in results:
            review = reviews.get(" | ".join(sorted((r["a"], r["b"]))))
            valid = review and review["texts"] == self._texts(r["a"], r["b"])
            r["status"], r["review"] = (review["decision"], review) if valid else ("needs human review", None)
        return results
