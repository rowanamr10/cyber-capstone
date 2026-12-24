"""Builds the parts of the platform once, in the right order, for the API and for the command line tools."""
from types import SimpleNamespace

from grc.aar import AfterAction
from grc.breach import Breaches
from grc.compliance import Compliance
from grc.continuity import Continuity
from grc.dashboard import Audit
from grc.knowledge import load_frameworks
from grc.live import LiveRisk, cli_evidence, stored_evidence
from grc.mapping import Mapper
from grc.policies import PolicyWriter
from grc.registry import Registry
from grc.risk import RiskRegister
from grc.signoff import FOLDER, Decisions
from grc.threat_model import ThreatModel
from grc.treatment import Treatment


def build(mapper, registry, evidence=None, live_file=None, folder=FOLDER):
    """evidence: findings and incidents, None = our samples. live_file: read them from there and keep new ones there."""
    compliance = Compliance(mapper, registry, **(stored_evidence(live_file) if live_file else evidence or {}))
    register = RiskRegister(list(compliance.risks.values()))
    live = LiveRisk(compliance, register, live_file)
    threats = ThreatModel(registry, compliance.findings, compliance.incidents)
    continuity = Continuity(threats)
    breaches = Breaches(compliance, continuity, folder)
    reviews, writer = AfterAction(live, continuity, breaches), PolicyWriter(compliance)
    return SimpleNamespace(compliance=compliance, register=register, live=live, threats=threats, continuity=continuity,
                           breaches=breaches, reviews=reviews, writer=writer, treatment=Treatment(live),
                           audit=Audit(folder), decisions=Decisions(live, writer, folder, reviews))


def for_cli():
    return build(Mapper(load_frameworks()), Registry(), cli_evidence()[0])
