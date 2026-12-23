"""Generate the internal documents and check the AI models.

  python policies.py                       write all documents to out/policies/ (policy, standard, procedure)
  python policies.py ACCESS                print the three tiers of one topic
  python policies.py --models              the AI models of our projects and what governs them
  python policies.py --draft CTL-02        ask Claude for a new draft of a procedure (nothing is saved)
"""
import argparse
import textwrap

from grc.ai_models import ModelRegister
from grc.compliance import Compliance
from grc.knowledge import load_frameworks
from grc.live import LiveRisk, cli_evidence
from grc.mapping import Mapper
from grc.policies import FOLDER, PolicyWriter, check_tier
from grc.registry import ROOT, Registry
from grc.risk import RiskRegister
from grc.signoff import Decisions


def say(text, indent=2):
    print(textwrap.fill(str(text), 110, initial_indent=" " * indent, subsequent_indent=" " * (indent + 2)))


def print_models(register):
    for m in register.report():
        gaps = [c for c in m["checks"] if c["result"] == "gap"]
        print(f"\n{m['model_id']} {m['name']}  ({m['team']}, {m['model']}, {m['hosting']})  "
              f"{len(m['checks']) - len(gaps)} of {len(m['checks'])} checks ok")
        for c in m["checks"]:
            say(f"{c['result'].upper():<4} {c['question']} {c['reason']} [{', '.join(c['clauses'])}]", 4)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("topic", nargs="?")
    p.add_argument("--models", action="store_true")
    p.add_argument("--draft", metavar="CONTROL")
    a = p.parse_args()

    compliance = Compliance(Mapper(load_frameworks()), Registry(), **cli_evidence()[0])
    writer = PolicyWriter(compliance)
    approvals = Decisions(LiveRisk(compliance, RiskRegister(list(compliance.risks.values()))), writer).policy_approvals()
    if a.models:
        print_models(ModelRegister(compliance.registry.people, compliance.findings))
    elif a.draft:
        if a.draft not in compliance.controls:
            p.error(f"unknown control {a.draft}")
        from grc.llm import draft_procedure
        draft, problem = draft_procedure(compliance.controls[a.draft], list(writer.changes[a.draft]))
        problems = [problem] if problem else check_tier(3, draft)
        if problems:
            print(f"No draft: {'; '.join(problems)}")
        else:
            print(f"DRAFT by Claude for {a.draft}, a person must check it\nWho: {draft['who']}\nWhen: {draft['when']}")
            for n, step in enumerate(draft["steps"], start=1):
                say(f"{n}. {step}")
            print(f"Keep as proof: {draft['record']}")
    elif a.topic:
        policy_id = f"POL-{a.topic.upper()}"
        if policy_id not in compliance.policies:
            p.error(f"choose one of: {', '.join(i.removeprefix('POL-') for i in compliance.policies)}")
        for tier in (1, 2, 3):
            print(writer.write(policy_id, tier, approvals.get(policy_id)))
    else:
        paths = writer.save_all(approvals=approvals)
        changes = sum(map(len, writer.changes.values()))
        print(f"{len(paths)} documents written to {FOLDER.relative_to(ROOT)}: {len(compliance.policies)} topics, 3 tiers each")
        print(f"{changes} required changes written into the standards. {len(approvals)} of {len(compliance.policies)} topics approved, "
              "the rest are drafts: python decide.py policy ...")
