import json

import pymupdf
import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.ingest import ingest, split_clauses, who_must_act
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.obligations import parse_obligations
from grc.registry import ROOT
from grc.search import SearchIndex

PAGES = [
    """(1) This recital explains the purpose and shall not become a requirement.
Article 1
Subject matter
This circular sets rules for online shops.
Article 2
Retention of records
1. The operator shall keep transaction records for five years.
2. The operator shall not delete a record before the end of that period, as set out in
Article 2(1) of this circular.""",
    """Article 3
Incident reports
1. Where an incident affects customers, the operator shall:
(a) notify the Authority within 24 hours of becoming aware of it;
(b) submit a final report not later than one month after the notice.
The Authority shall answer within five working days.
2. Member States shall ensure that operators take
suitable security measures.""",
    """Article 4
Backups
Backups shall be tested at least every six months.
ANNEX
Article 9
Nothing here
This shall not be read.""",
]


def make_pdf(pages=PAGES, footer="Official Circular, page {}"):
    pdf = pymupdf.open()
    for number, text in enumerate(pages, start=1):
        page = pdf.new_page()
        for i, line in enumerate([*text.splitlines(), footer.format(number)]):
            page.insert_text((50, 60 + 18 * i), line, fontsize=10)
    return pdf.tobytes()


@pytest.fixture(scope="module")
def circular():
    return ingest(make_pdf(), "CIRC1", "Test circular")


def by_ref(framework):
    return {r["ref"]: r for r in framework["requirements"]}


def test_clauses_keep_their_article_and_page(circular):
    found = by_ref(circular)
    assert {ref: r["page"] for ref, r in found.items()} == {
        "Art. 2(1)": 1, "Art. 2(2)": 1, "Art. 3(1)(a)": 2, "Art. 3(1)(b)": 2, "Art. 3(1) end": 2, "Art. 3(2)": 2,
        "Art. 4": 3}
    assert found["Art. 2(1)"]["title"] == "Retention of records"
    assert "Official Circular" not in " ".join(r["text"] for r in found.values())


def test_a_point_carries_the_sentence_it_belongs_to(circular):
    first = by_ref(circular)["Art. 3(1)(a)"]
    o = first["obligations"][0]
    assert first["text"].startswith("Where an incident affects customers, the operator shall: notify the Authority")
    assert (o["actor"], o["action"], o["deadlines"]) == ("the operator", "notify", ["within 24 hours"])
    assert "Where an incident affects customers" in o["conditions"]


def test_who_must_act(circular):
    found = by_ref(circular)
    assert found["Art. 3(1) end"]["obligations"][0]["applies_to"] == "public body"
    ours = found["Art. 3(2)"]["obligations"][0]  # "Member States shall ensure that operators take..."
    assert (ours["actor"], ours["action"], ours["applies_to"]) == ("operators", "take", "organization")
    assert found["Art. 2(2)"]["obligations"][0]["type"] == "prohibition"


@pytest.mark.parametrize("text, deadline", [
    ("Logs shall be retained for at least 12 months, with three months immediately available.", ["for at least 12 months"]),
    ("Accounts shall be reviewed at least every six months.", ["at least every six months"]),
    ("The entity shall report without undue delay and in any event within 72 hours.", ["within 72 hours",
                                                                                      "without undue delay"]),
    ("The entity shall train its staff.", []),
])
def test_deadlines(text, deadline):
    assert parse_obligations(text)[0]["deadlines"] == deadline


@pytest.mark.parametrize("data, message", [
    (b"hello", "not a PDF"),
    (b"%PDF-1.7 broken", "cannot be read|no text"),
    (make_pdf(["", ""], footer=""), "scanned image"),
    (make_pdf(["A letter without any numbered article. " * 2, "It shall be ignored. " * 4]), "no numbered articles"),
])
def test_bad_files_are_refused_with_a_reason(data, message):
    with pytest.raises(ValueError, match=message):
        ingest(data, "BAD", "Bad")


def test_upload_api_makes_the_regulation_searchable_at_once(tmp_path):
    frameworks = load_frameworks(FRAMEWORKS)
    client = TestClient(create_app(frameworks=frameworks, index=SearchIndex(frameworks), uploads=tmp_path))
    send = {"files": {"file": ("c.pdf", make_pdf())}, "data": {"framework_id": "CIRC1", "name": "Test circular"}}
    assert client.post("/api/v1/frameworks", **send).json()["requirement_count"] == 7
    hit = client.get("/api/v1/requirements/search", params={"q": "transaction records", "framework": "CIRC1"}).json()[0]
    assert (hit["req_id"], hit["page"]) == ("CIRC1:Art. 2(1)", 1)
    assert client.post("/api/v1/frameworks", **send).status_code == 409  # never overwritten silently
    send["data"]["framework_id"] = "../X"
    assert client.post("/api/v1/frameworks", **send).status_code == 422
    assert "CIRC1" in load_frameworks(FRAMEWORKS, tmp_path)  # still there after a restart


@pytest.fixture(scope="module")
def nis2():
    return ingest((ROOT / "data" / "samples" / "nis2.pdf").read_bytes(), "NIS2", "NIS2 Directive")


def test_a_real_law_is_split_into_its_clauses(nis2):
    found = by_ref(nis2)
    assert [f"Art. 21(2)({c})" for c in "abcdefghij" if f"Art. 21(2)({c})" not in found] == []
    assert found["Art. 21(2)(h)"]["focus"].startswith("policies and procedures regarding the use of cryptography")
    assert found["Art. 21(2)(h)"]["page"] == 48
    early_warning = found["Art. 23(4)(a)"]["obligations"][0]
    assert (early_warning["actor"], early_warning["action"]) == ("the entities concerned", "submit")
    assert "within 24 hours" in early_warning["deadlines"]


def test_duties_of_organizations_are_found_in_a_real_law(nis2):
    # The rules were adjusted while looking at this law, so this is a regression check, not an independent score.
    truth = json.loads((ROOT / "data" / "evaluation" / "nis2_duties.json").read_text(encoding="utf-8"))
    right = set(truth["organization_duties"])
    answer = {r["ref"]: who_must_act(r) for r in nis2["requirements"]}
    found = {ref for ref, who in answer.items() if who == "organization"}
    assert found <= right and len(found) >= 45  # of 49
    assert all(answer[ref] == "unclear" for ref in right - found)  # the missed ones ask for a human, not hidden


def test_a_sentence_that_starts_a_line_with_annex_does_not_end_the_law():
    lines = [(1, "Article 1"), (1, "Duties"), (1, "1. Products shall meet the list in"), (1, "Annex I, and be tested."),
             (1, "2. The provider shall keep records."), (2, "ANNEX I"), (2, "The provider shall ignore this.")]
    assert [c["ref"] for c in split_clauses(lines)] == ["Art. 1(1)", "Art. 1(2)"]
