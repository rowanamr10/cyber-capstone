"""
Orchestrator for the Software Security (CNC 418) agent.

Ties everything together:
  load GRC asset profiles -> plan task order (planner) -> run each module
  (base.run enforces verification) -> collect verified findings.

Runs in Standalone mode by default (assets read from shared/mock/assets.json),
or Integrated mode when given a live API-01 URL.
"""

import json
from pathlib import Path

from agent.execution import ScopedClient
from agent.state import StateStore
from agent.oob import OOBListener
from agent.planner import plan
from agent.modules.base import Context
from agent.modules.web import WebModule
from agent.modules.logic import LogicModule
from agent.modules.llm import LLMModule
from agent.modules.api import APIModule

MODULES = {m.name: m for m in [WebModule(), LogicModule(), LLMModule(), APIModule()]}

DEFAULT_ASSETS = Path(__file__).resolve().parents[2] / "shared" / "mock" / "assets.json"


def load_assets(source: str | Path = DEFAULT_ASSETS, client: ScopedClient = None) -> list[dict]:
    """Standalone: read the mock file. Integrated: GET the live API-01 URL."""
    if isinstance(source, str) and source.startswith("http"):
        return client.get(source).json()
    return json.loads(Path(source).read_text())


class Orchestrator:
    def __init__(self, client, state, listener=None, creds=None, ask_llm=None, llm=None):
        self.client = client
        self.state = state
        self.listener = listener
        self.creds = creds or {}
        self.ask_llm = ask_llm
        self.llm = llm

    def run(self, assets: list[dict]) -> list:
        findings = []
        tasks = plan(assets, self.state.summary_for_llm(), self.llm)
        for task in tasks:
            module = MODULES.get(task["module"])
            if module is None:
                continue
            ctx = Context(
                client=self.client, state=self.state,
                base_url=self._base_url(assets, task["asset_id"]),
                target_asset=task["asset_id"],
                listener=self.listener, creds=self.creds, ask_llm=self.ask_llm,
            )
            findings.extend(module.run(ctx))
        return findings

    @staticmethod
    def _base_url(assets, asset_id) -> str:
        for a in assets:
            if a["asset_id"] == asset_id:
                url = a["ip_or_url"]
                return url if url.startswith("http") else f"http://{url}"
        return ""
