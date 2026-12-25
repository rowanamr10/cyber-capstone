"""Release quality gates for the AI parts (SRS E06-01): three numbers, each with a threshold.

  citation_validity   of the briefs an LLM wrote, how many cite only evidence that exists (bad ones are refused)
  poc_precision       of the findings reported, how many are really verified (anti-hallucination, M04-03)
  xai_completeness    of the incidents, how many explain themselves with both evidence and an action

A gate that is below its threshold fails the release. The thresholds are ours and are stated, not hidden.
"""
import re

THRESHOLDS = {"citation_validity": 1.0, "poc_precision": 1.0, "xai_completeness": 1.0}
_EVIDENCE = re.compile(r"evt-\d+|request|HTTP|match|from \d")


def _ratio(good, total):
    return 1.0 if total == 0 else round(good / total, 3)


def citation_validity(briefs):
    """briefs: the brief dicts Blue produced. An LLM brief is good if it was not rejected for a bad citation."""
    llm = [b for b in briefs if b.get("generated_by") == "llm" or "llm_rejected" in b]
    good = [b for b in llm if b.get("generated_by") == "llm"]
    return _ratio(len(good), len(llm)), len(llm)


def poc_precision(findings):
    """A reported finding must carry exploit_status 'verified'. Red never exports anything else (verified by GRC too)."""
    verified = [f for f in findings if f.get("exploit_status") == "verified"]
    return _ratio(len(verified), len(findings)), len(findings)


def xai_completeness(incidents):
    """An incident explains itself if its text names concrete evidence and the action that was taken."""
    def complete(i):
        text = i.get("explanation", "")
        return bool(_EVIDENCE.search(text)) and "Actions:" in text
    return _ratio(sum(complete(i) for i in incidents), len(incidents)), len(incidents)


def evaluate(findings, incidents, briefs):
    """All three gates with their thresholds and a pass/fail. Returns (rows, released)."""
    measured = {"citation_validity": citation_validity(briefs), "poc_precision": poc_precision(findings),
                "xai_completeness": xai_completeness(incidents)}
    rows = [{"gate": name, "value": value, "n": n, "threshold": THRESHOLDS[name], "pass": value >= THRESHOLDS[name]}
            for name, (value, n) in measured.items()]
    return rows, all(r["pass"] for r in rows)
