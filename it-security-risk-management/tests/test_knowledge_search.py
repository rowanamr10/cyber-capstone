import json

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.knowledge import FRAMEWORKS as PRELOADED
from grc.knowledge import all_requirements, load_frameworks
from grc.search import SearchIndex, build_index

FRAMEWORKS = load_frameworks(PRELOADED)  # not the uploads of this computer

# question in everyday words -> requirements that answer it
QUESTIONS = {
    "who do we have to tell after customer details leak": {"GDPR:Art. 33(1)", "GDPR:Art. 34(1)", "PDPL:Art. 7(1)",
                                                          "PDPL:Art. 7(2)", "PDPL:Art. 2(5)"},
    "a customer wants us to wipe everything we know about them": {"GDPR:Art. 17(1)", "PDPL:Art. 2(3)", "PDPL:Art. 4(7)"},
    "how long to keep audit logs": {"PCIDSS:10.5.1", "NIST80053:AU-11"},
    "sending customer information to a cloud server in another country": {"GDPR:Art. 44", "PDPL:Art. 14"},
    "log in with a password and a code from the phone": {"PCIDSS:8.4.2", "ISO27001:A.8.5", "NIST80053:IA-2"},
    "stop SQL injection in our own code": {"PCIDSS:6.2.4", "ISO27001:A.8.28", "NIST80053:SI-10"},
    "backup data centre if the main one burns down": {"NIST80053:CP-7", "ISO27001:A.8.14", "ISO27001:A.5.30"},
    "check that the machine learning model works before release": {"ISO42001:A.6.2.4", "ISO42001:A.6.2.5"},
}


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


def answered(index):
    """Questions with at least one right clause in the top 5."""
    return {q for q, answers in QUESTIONS.items() if answers & {r["req_id"] for r in index.search(q, top=5)}}


def test_search_by_meaning_answers_more_everyday_questions_than_keywords(index):
    # 7 of 8 against 4 of 8. Known miss: "backup data centre..." finds data backup, not the alternate site.
    hybrid, keyword = answered(index), answered(SearchIndex(FRAMEWORKS))
    assert len(hybrid) >= 7 and len(hybrid) > len(keyword)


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
