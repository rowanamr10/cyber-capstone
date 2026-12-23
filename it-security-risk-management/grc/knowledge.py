"""Step 3.2 - the regulatory knowledge base (SRS M08-01).

One JSON file per framework in data/frameworks/. The code never mentions a framework by name: adding a file is
enough to add a framework, which is what "standard-neutral" means.
"""
import json
from pathlib import Path

from grc.registry import ROOT

FRAMEWORKS = ROOT / "data" / "frameworks"


def check_framework(framework):
    """What is wrong with a framework record. Empty list = valid."""
    name = framework.get("framework_id", "?")
    problems = [f"{name}: missing {k}" for k in ("framework_id", "name", "version", "kind", "source_url", "requirements")
                if not framework.get(k)]
    seen = set()
    for r in framework.get("requirements") or []:
        ref = r.get("ref")
        if not (ref and r.get("title") and r.get("text")):
            problems.append(f"{name}: a requirement has no ref, title or text: {r}")
        if ref in seen:
            problems.append(f"{name}: {ref} is listed twice")
        seen.add(ref)
    return problems


def load_frameworks(folder=FRAMEWORKS):
    """All frameworks by id. Every requirement gets an id such as "GDPR:Art. 33(1)" so it can always be traced."""
    frameworks = {}
    for path in sorted(Path(folder).glob("*.json")):
        framework = json.loads(path.read_text(encoding="utf-8"))
        problems = check_framework(framework)
        if problems:
            raise ValueError(f"{path.name}:\n  " + "\n  ".join(problems))
        fid = framework["framework_id"]
        for r in framework["requirements"]:
            r["framework_id"], r["req_id"] = fid, f"{fid}:{r['ref']}"
        frameworks[fid] = framework
    return frameworks


def all_requirements(frameworks):
    return [r for f in frameworks.values() for r in f["requirements"]]
