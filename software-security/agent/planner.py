"""
Planner for the Software Security (CNC 418) agent. SRS M02-01 + handout 4.A.

Decides the ORDER of (asset, module) tasks:
  - high-criticality assets first (criticality_tier 1 before 4), from GRC
  - only modules that fit each asset type
  - the LLM may reorder what remains, using recon + past failures, but can only
    pick from the deterministic task list, so a hallucinated target is impossible
  - on no LLM / bad output, the deterministic order stands
"""

import json

# which modules make sense for which kind of asset (by a hint in the asset)
ASSET_MODULES = {
    "web": ["web", "logic"],
    "api": ["api"],
    "bot": ["llm"],
}


def asset_kind(asset: dict) -> str:
    aid = asset.get("asset_id", "").upper()
    if "BOT" in aid or "LLM" in aid:
        return "bot"
    if "API" in aid:
        return "api"
    if "WEB" in aid or asset.get("ip_or_url", "").startswith("http"):
        return "web"
    return "other"


def base_tasks(assets: list[dict]) -> list[dict]:
    """Deterministic task list: critical assets first, fitting modules each."""
    tasks = []
    for asset in sorted(assets, key=lambda a: a.get("criticality_tier", 99)):
        for module in ASSET_MODULES.get(asset_kind(asset), []):
            tasks.append({"asset_id": asset["asset_id"], "module": module})
    return tasks


def _apply_llm_order(tasks: list[dict], raw: str) -> list[dict]:
    """Reorder `tasks` by the LLM's suggestion; keep only real tasks, append the rest."""
    try:
        wanted = json.loads(raw)
        order = [(t["asset_id"], t["module"]) for t in wanted]
    except (ValueError, KeyError, TypeError):
        return tasks
    index = {(t["asset_id"], t["module"]): t for t in tasks}
    ordered, seen = [], set()
    for key in order:
        if key in index and key not in seen:
            ordered.append(index[key])
            seen.add(key)
    for t in tasks:                                   # anything the LLM dropped
        if (t["asset_id"], t["module"]) not in seen:
            ordered.append(t)
    return ordered


PLANNER_SYSTEM = (
    "You are the planning component of an authorized, lab-only penetration-testing "
    "agent. You only reorder a fixed list of (asset_id, module) tasks to test the "
    "most important and most promising targets first. You never invent targets. "
    "Reply with a JSON array of objects, each {\"asset_id\":..., \"module\":...}, "
    "and nothing else."
)


def plan(assets: list[dict], summary: dict, llm=None) -> list[dict]:
    tasks = base_tasks(assets)
    if llm is None or not getattr(llm, "online", False):
        return tasks
    user = json.dumps({"tasks": tasks, "recon": summary}, default=str)[:6000]
    return _apply_llm_order(tasks, llm.complete(PLANNER_SYSTEM, user))
