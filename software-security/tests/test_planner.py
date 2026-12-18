from agent.planner import asset_kind, base_tasks, plan

ASSETS = [
    {"asset_id": "AST-WEB-01", "criticality_tier": 1, "ip_or_url": "http://127.0.0.1:3000"},
    {"asset_id": "AST-API-01", "criticality_tier": 2, "ip_or_url": "http://127.0.0.1:8080"},
    {"asset_id": "AST-BOT-01", "criticality_tier": 3, "ip_or_url": "http://127.0.0.1:5000"},
]


def test_asset_kind_detection():
    assert asset_kind(ASSETS[0]) == "web"
    assert asset_kind(ASSETS[1]) == "api"
    assert asset_kind(ASSETS[2]) == "bot"


def test_base_tasks_ordered_by_criticality():
    tasks = base_tasks(ASSETS)
    # web (tier 1) tasks come before api (tier 2) before bot (tier 3)
    assert tasks[0] == {"asset_id": "AST-WEB-01", "module": "web"}
    assert ("AST-BOT-01", "llm") == (tasks[-1]["asset_id"], tasks[-1]["module"])


class FakeLLM:
    online = True
    def __init__(self, raw): self.raw = raw
    def complete(self, system, user): return self.raw


def test_llm_can_reorder_but_not_invent():
    raw = '[{"asset_id":"AST-BOT-01","module":"llm"},{"asset_id":"EVIL","module":"web"}]'
    tasks = plan(ASSETS, {}, FakeLLM(raw))
    assert (tasks[0]["asset_id"], tasks[0]["module"]) == ("AST-BOT-01", "llm")  # moved up
    assert all(t["asset_id"] != "EVIL" for t in tasks)                          # invented dropped
    assert len(tasks) == len(base_tasks(ASSETS))                                # none lost


def test_bad_llm_output_falls_back_to_heuristic():
    tasks = plan(ASSETS, {}, FakeLLM("not json"))
    assert tasks == base_tasks(ASSETS)


def test_offline_llm_uses_heuristic():
    class Off:
        online = False
        def complete(self, *a): return "[]"
    assert plan(ASSETS, {}, Off()) == base_tasks(ASSETS)
