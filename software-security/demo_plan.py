"""
Demo for Step 1.6: show the orchestrator reading GRC asset criticality and
planning the task order (most critical assets first). Works offline (no API key).
A full live exploitation run is wired up in Step 1.10 (validation scenarios).
"""
import json

from agent.orchestrator import load_assets
from agent.planner import plan
from agent.llm_client import LLMClient

assets = load_assets()                      # Standalone: shared/mock/assets.json
llm = LLMClient()                           # offline unless ANTHROPIC_API_KEY is set
print("LLM planning:", "online" if llm.online else "offline (heuristic)")
print(f"Loaded {len(assets)} assets from GRC.\n")

tasks = plan(assets, {"recent_failures": []}, llm)
print("Planned order (asset_id, criticality_tier -> module):")
tier = {a["asset_id"]: a["criticality_tier"] for a in assets}
for i, t in enumerate(tasks, 1):
    print(f"  {i:>2}. {t['asset_id']} (tier {tier.get(t['asset_id'])}) -> {t['module']}")
