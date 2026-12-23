"""Step 3.4: mapping, explanation, conflicts and human decisions."""
import json
import sys
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.conflicts import find_conflicts
from grc.knowledge import FRAMEWORKS, load_frameworks, prepare
from grc.llm import check, second_opinion
from grc.mapping import DUTIES, Mapper
from grc.reviews import Reviews
from grc.search import SearchIndex
from map import evaluate


def law(framework_id, *texts, **more):
    return prepare({"framework_id": framework_id, "name": framework_id, "version": "1", "kind": "law", "source_url": "x",
                    "requirements": [{"ref": f"Art. {n}", "title": "Rule", "text": t} for n, t in enumerate(texts, 1)]} | more)


def relation(text_a, text_b, **more):
    m = Mapper({"AA": law("AA", text_a, **more), "BB": law("BB", text_b)}).pair("AA:Art. 1", "BB:Art. 1")
    return m["relation"], m["only_a"], m["only_b"]


@pytest.fixture(scope="module")
def mapper():
    return Mapper(load_frameworks(FRAMEWORKS))


def test_duty_list_is_well_formed():
    ids = [d["id"] for d in DUTIES]
    assert len(ids) == len(set(ids)) and all(d["label"] and d["find"] for d in DUTIES)


def test_the_four_relations():
    backup = "The organization shall make a backup of its data."
    assert relation(backup, "The operator shall keep backups.")[0] == "equivalent"
    assert relation(backup, "Backups shall be made and regularly tested.") == ("partial", [], ["it is tested"])
    assert relation("Backups shall be made every 7 days.", "Backups shall be made and regularly tested.")[0] == "overlapping"
    assert relation(backup, "Staff shall receive training.")[0] == "none"


def test_deadline_scope_and_exception_change_the_relation():
    fast = "The controller shall notify the authority of a breach within 24 hours."
    slow = "The controller shall notify the authority of a breach within 72 hours."
    assert relation(fast, slow) == ("partial", ["time: within 24 hours"], [])
    assert relation(slow, slow, scope="personal data")[2] == ["scope: all information, not only personal data"]
    _, only_a, only_b = relation(slow[:-1] + ", unless there is no risk.", slow)
    assert not only_a and only_b[0].startswith("no exception")
    keep = "Audit records shall be retained for at least {} months."
    assert relation(keep.format(12), keep.format(6))[1] == ["time: for at least 12 months"]  # longer is stricter here


def test_similar_words_alone_never_make_a_mapping(mapper):
    # "access" to a building or a system is not a person's access to their own data
    assert mapper.pair("ISO27001:A.5.15", "GDPR:Art. 15")["relation"] == "none"
    assert mapper.pair("ISO42001:A.2.2", "ISO27001:Clause 5.2")["relation"] == "none"


def test_the_evidence_is_really_in_the_clauses(mapper):
    for row in mapper.map("GDPR", "PDPL"):
        for m in row["matches"]:
            a, b = mapper.requirement(m["a"]), mapper.requirement(m["b"])
            assert m["shared"] and m["reason"]
            for s in m["shared"]:
                assert s["words_a"] in f"{a['title']}. {a['text']}" and s["words_b"] in f"{b['title']}. {b['text']}"


def test_mapping_is_many_to_many_and_symmetric(mapper):
    forward = {(m["a"], m["b"], m["relation"]) for r in mapper.map("PCIDSS", "ISO27001") for m in r["matches"]}
    back = {(m["b"], m["a"], m["relation"]) for r in mapper.map("ISO27001", "PCIDSS") for m in r["matches"]}
    assert forward == back
    assert max(sum(a == x for a, _, _ in forward) for x in {a for a, _, _ in forward}) > 1
    assert max(sum(b == x for _, b, _ in forward) for x in {b for _, b, _ in forward}) > 1


def test_labelled_pairs(mapper):
    score, _ = evaluate(mapper)
    assert (score["related found"], score["related"], score["wrongly linked"]) == (50, 51, 0)
    assert score["exact"] >= 49 and score["conflicts found"] == score["conflicts"] == 4


def test_conflicts_show_both_citations_and_are_left_to_a_person(mapper):
    conflicts = {(c["a"], c["b"]): c for c in find_conflicts(mapper)}
    c = conflicts["GDPR:Art. 17(1)", "PCIDSS:10.5.1"]
    assert "erase" in c["citation_a"]["text"] and "12 months" in c["citation_b"]["text"]
    assert c["exceptions_to_check"] == ["GDPR:Art. 17(3)(b)"] and c["options"] and c["question"].endswith("?")
    assert not any(b == "NIST80053:AU-11" for _, b in conflicts)  # a period we define ourselves can be adapted


def test_conflict_rules_work_for_a_law_nobody_prepared(mapper):
    bank = law("BANK", "The bank shall keep customer transaction records for at least five years.",
               "The manufacturer shall keep the technical documentation for at least 10 years.")
    found = find_conflicts(Mapper(mapper.frameworks | {"BANK": bank}))
    assert {c["b"] for c in found if c["b"].startswith("BANK")} == {"BANK:Art. 1"}  # documentation names no person


def test_a_decision_needs_a_name_and_a_reason_and_expires_with_the_text(tmp_path):
    frameworks = {"AA": law("AA", "Backups shall be made."), "BB": law("BB", "Backups shall be kept.")}
    mapper = Mapper(frameworks)
    reviews = Reviews(mapper, tmp_path / "r.json")
    pair = ("AA:Art. 1", "BB:Art. 1")
    status = lambda: reviews.apply([mapper.pair(*pair)])[0]["status"]
    assert status() == "needs human review"
    for bad in (("confirmed", "", "x"), ("confirmed", "Sara", " "), ("maybe", "Sara", "x")):
        with pytest.raises(ValueError):
            reviews.decide(*pair, *bad)
    reviews.decide(*pair[::-1], "confirmed", "Sara", "same duty")
    assert status() == "confirmed"
    frameworks["BB"]["requirements"][0]["text"] = "Backups shall be encrypted."
    assert status() == "needs human review"


def test_api(tmp_path):
    frameworks = load_frameworks(FRAMEWORKS)
    client = TestClient(create_app(frameworks=frameworks, index=SearchIndex(frameworks), reviews_file=tmp_path / "r.json"))
    rows = client.get("/api/v1/mappings", params={"source": "GDPR", "target": "PDPL"}).json()["rows"]
    assert len(rows) == 24 and any(r["framework_specific"] for r in rows)
    assert client.get("/api/v1/mappings", params={"source": "GDPR", "target": "XX"}).status_code == 404
    decision = {"a": "GDPR:Art. 17(1)", "b": "PCIDSS:10.5.1", "decision": "confirmed", "by": "Sara", "note": "logs hold names"}
    assert client.post("/api/v1/reviews", json=decision).status_code == 201
    assert [c["status"] for c in client.get("/api/v1/conflicts").json()].count("confirmed") == 1
    assert client.post("/api/v1/reviews", json=decision | {"note": ""}).status_code == 422
    assert client.post("/api/v1/reviews", json=decision | {"a": "GDPR:Art. 999"}).status_code == 404


def test_second_opinion_is_dropped_when_it_invents_a_quote(monkeypatch):
    a, b = {"text": "Backups shall be made."}, {"text": "Copies shall be kept."}
    good = {"relation": "equivalent", "reason": "same", "quote_a": "backups shall be made", "quote_b": "Copies shall be kept"}
    assert check(good, a, b) == good
    assert check(good | {"quote_b": "Copies must be encrypted"}, a, b) is None

    def client(answer):
        block = SimpleNamespace(type="text", text=json.dumps(answer))
        response = SimpleNamespace(stop_reason="end_turn", content=[block])
        return SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=lambda **k: response)))
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace())
    assert second_opinion(a, b, client(good)) == (good, None)
    assert second_opinion(a, b, client(good | {"quote_a": "invented words"}))[0] is None
    monkeypatch.setitem(sys.modules, "anthropic", None)  # not installed
    assert "not installed" in second_opinion(a, b)[1]
