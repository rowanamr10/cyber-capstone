import copy
import json
import time

import pytest
from fastapi.testclient import TestClient

from grc.api import create_app
from grc.knowledge import FRAMEWORKS, load_frameworks
from grc.registry import ROOT, Registry, schema_problems
from grc.search import SearchIndex

ENTERPRISE = json.loads((ROOT / "data" / "enterprise.json").read_text(encoding="utf-8"))


def make_client():
    frameworks = load_frameworks(FRAMEWORKS)
    return TestClient(create_app(frameworks=frameworks, index=SearchIndex(frameworks)))  # keyword search only: fast


def test_every_asset_has_an_owner_a_value_and_a_tier():
    assets = Registry().assets
    assert len(assets) == 6
    for asset in assets.values():
        assert asset["owner"] and asset["value_egp"] > 0 and 1 <= asset["criticality_tier"] <= 4


def test_the_company_has_every_asset_type_the_srs_asks_for():
    types = {a["type"] for a in Registry().assets.values()}
    assert types == {"web_app", "api", "llm_chatbot", "windows_ad", "linux_host", "firewall"}


@pytest.mark.parametrize("field, value, message", [
    ("owner", "u-nobody", "is not a risk owner"),
    ("owner", "u-red", "is not a risk owner"),
    ("depends_on", ["AST-GHOST-01"], "unknown asset AST-GHOST-01"),
])
def test_bad_company_data_is_refused(field, value, message):
    bad = copy.deepcopy(ENTERPRISE)
    bad["assets"]["AST-WEB-01"][field] = value
    with pytest.raises(ValueError, match=message):
        Registry(enterprise=bad)


def test_a_profile_that_breaks_the_contract_is_refused():
    profiles = copy.deepcopy(Registry().profiles)
    profiles[0]["criticality_tier"] = 9
    with pytest.raises(ValueError, match="AST-WEB-01: criticality_tier"):
        Registry(profiles=profiles)


def test_api_01_matches_the_frozen_contract_and_is_fast():
    client = make_client()
    start = time.perf_counter()
    response = client.get("/api/v1/assets/profile")
    assert time.perf_counter() - start < 0.5  # SRS M01-02: under 500 ms
    assert response.status_code == 200 and len(response.json()) == 6
    for profile in response.json():
        assert schema_problems(profile, "asset_profile.schema.json") == []


def test_api_01_does_not_leak_internal_fields():
    body = make_client().get("/api/v1/assets/profile").text
    assert "value_egp" not in body and "owner" not in body
