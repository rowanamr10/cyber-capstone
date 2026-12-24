import json

import pytest
from fastapi.testclient import TestClient

from evaluate import answered
from grc.api import create_app
from grc.knowledge import FRAMEWORKS as PRELOADED
from grc.knowledge import all_requirements, load_frameworks
from grc.search import SearchIndex, build_index

FRAMEWORKS = load_frameworks(PRELOADED)  # not the uploads of this computer



@pytest.fixture(scope="module")
def index():
    index = build_index(FRAMEWORKS)
    if index.vectors is None:
        pytest.skip("the language model could not be downloaded")
    return index


def test_all_required_frameworks_are_loaded():
    assert {"ISO27001", "ISO42001", "PCIDSS", "GDPR", "PDPL", "NIST80053", "NIST80030"} == set(FRAMEWORKS)


def test_every_requirement_is_traceable():
    requirements = all_requirements(FRAMEWORKS)
    assert len({r["req_id"] for r in requirements}) == len(requirements) == 180
    assert all(r["ref"] and r["text"] for r in requirements)


def test_a_bad_framework_file_is_refused(tmp_path):
    bad = {"framework_id": "X", "name": "X", "version": "1", "kind": "standard", "source_url": "x",
           "requirements": [{"ref": "1", "title": "a", "text": "b"}, {"ref": "1", "title": "a", "text": ""}]}
    (tmp_path / "x.json").write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ValueError, match="listed twice"):
        load_frameworks(tmp_path)


def test_a_new_framework_needs_no_code_change(tmp_path):
    new = {"framework_id": "NEW", "name": "New circular", "version": "1", "kind": "regulation", "source_url": "x",
           "requirements": [{"ref": "Rule 1", "title": "Drones", "text": "Drones shall be registered."}]}
    (tmp_path / "new.json").write_text(json.dumps(new), encoding="utf-8")
    assert SearchIndex(load_frameworks(tmp_path)).search("drone")[0]["req_id"] == "NEW:Rule 1"


def test_keyword_search_works_without_the_model():
    results = SearchIndex(FRAMEWORKS).search("audit log retention", top=3)
    assert "PCIDSS:10.5.1" in {r["req_id"] for r in results}
    assert all(r["found_by"] == ["keyword"] for r in results)


def test_search_by_meaning_answers_more_everyday_questions_than_keywords(index):
    # 7 of 8 against 4 of 8. Known miss: "backup data centre..." finds data backup, not the alternate site.
    hybrid, keyword = answered(index)[0], answered(SearchIndex(FRAMEWORKS))[0]
    assert hybrid >= 7 and hybrid > keyword


def test_the_same_breach_rule_is_found_in_both_laws(index):
    query = "notify the authority of a personal data breach within 72 hours"
    assert index.search(query, "GDPR", 1)[0]["req_id"] == "GDPR:Art. 33(1)"
    assert index.search(query, "PDPL", 1)[0]["req_id"] == "PDPL:Art. 7(1)"


def test_nonsense_finds_nothing(index):
    assert index.search("qwxz blorp") == []


def test_search_api():
    client = TestClient(create_app(frameworks=FRAMEWORKS, index=SearchIndex(FRAMEWORKS)))
    assert len(client.get("/api/v1/frameworks").json()) == 7
    found = client.get("/api/v1/requirements/search", params={"q": "log retention", "framework": "PCIDSS"}).json()
    assert found[0]["req_id"] == "PCIDSS:10.5.1"
    assert client.get("/api/v1/requirements/search", params={"q": "logs", "framework": "NOPE"}).status_code == 404
    assert client.get("/api/v1/requirements/search", params={"q": ""}).status_code == 422
