"""What happens when a part of the platform fails (SRS E08-01, E06-01)."""
import httpx
import pytest

from loop.briefs import Briefs
from loop.drill import Drill
from loop.link import Link, NoContext

ASSET = {"asset_id": "AST-WEB-01", "hostname": "shop.lab.local", "ip_or_url": "http://172.20.0.10:3000", "criticality_tier": 1,
         "mtd_minutes": 240, "rpo_minutes": 15, "applicable_standards": ["GDPR"], "updated_at": "2026-12-18T09:00:00Z"}


def link(folder, answer):
    """A link to a GRC that behaves as the function says."""
    return Link("test", httpx.Client(transport=httpx.MockTransport(answer)), "http://127.0.0.1:1", folder)


def test_the_whole_drill_passes(tmp_path):
    results = Drill(tmp_path, show=lambda text: None).run()
    assert [r for r in results if not r["passed"]] == []
    assert len(results) == 24


def test_messages_wait_in_order_and_survive_a_restart(tmp_path):
    seen = []

    def works(request):
        seen.append(request.read())
        return httpx.Response(201, json={})

    assert link(tmp_path, lambda r: httpx.Response(503)).send("findings", [{"n": 1}, {"n": 2}])["waiting"] == 2
    result = link(tmp_path, works).flush()  # a new object: it only knows the file
    assert result["waiting"] == 0 and [b'1' in seen[0], b'2' in seen[1]] == [True, True]
    assert link(tmp_path, works).waiting == []


def test_a_refused_message_is_kept_with_the_reason(tmp_path):
    broken = link(tmp_path, lambda r: httpx.Response(422, json={"detail": "unknown asset"}))
    assert broken.send("findings", [{"n": 1}])["waiting"] == 0
    assert "unknown asset" in link(tmp_path, None).refused[0]["why"]


def test_wrong_profiles_are_not_used_and_not_saved(tmp_path):
    assert link(tmp_path, lambda r: httpx.Response(200, json=[ASSET])).assets() == [ASSET]
    wrong = link(tmp_path, lambda r: httpx.Response(200, json=[ASSET | {"criticality_tier": 9}]))
    assert wrong.assets() == [ASSET] and wrong.stale_since
    with pytest.raises(NoContext):
        (tmp_path / "empty").mkdir()
        link(tmp_path / "empty", lambda r: httpx.Response(200, json=[])).assets()


def test_without_an_llm_nothing_waits():
    incident = {"incident_id": "i", "techniques": ["T1190"], "reasons": ["sql"], "evidence_event_ids": ["evt-000001"],
                "target_asset": "AST-WEB-01", "src_ips": [], "first_seen_utc": "a", "last_seen_utc": "b", "severity": "high",
                "criticality_tier": 1, "confidence": "high"}
    briefs = Briefs()
    assert briefs.write(incident, {})["generated_by"] == "template" and not briefs.waiting
