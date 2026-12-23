"""Step 3.1 - the company registry (SRS M01-01).

shared/mock/assets.json  what Red and Blue may see: address, criticality tier, MTD, RPO, standards
data/enterprise.json     what only GRC knows: owner, value, kind of data, dependencies, people

Both are joined on asset_id. A mistake in the data stops the platform at startup with a clear message.
"""
import json
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT.parent / "shared"
ROLES = {"ciso", "risk_owner", "compliance_officer", "red_operator", "soc_analyst", "admin"}


FORMATS = FormatChecker()


@FORMATS.checks("date-time", raises=ValueError)
def _utc_time(text):
    """jsonschema skips this format unless an extra package is installed, and the contract asks for UTC with a Z."""
    if isinstance(text, str):
        datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in text else "%Y-%m-%dT%H:%M:%SZ")
    return True


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, data):
    """A crash while writing cannot leave half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_suffix(".tmp")
    new.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    new.replace(path)


def schema_problems(record, schema_name):
    """What is wrong with a record, compared with a frozen contract in shared/schemas/. Empty list = valid."""
    validator = Draft202012Validator(_read(SHARED / "schemas" / schema_name), format_checker=FORMATS)
    return [f"{'.'.join(map(str, e.path)) or 'record'}: {e.message}" for e in validator.iter_errors(record)]


class Registry:
    def __init__(self, profiles=None, enterprise=None):
        self.profiles = profiles if profiles is not None else _read(SHARED / "mock" / "assets.json")
        enterprise = enterprise if enterprise is not None else _read(ROOT / "data" / "enterprise.json")
        self.organization = enterprise["organization"]
        self.people = {p["user_id"]: p for p in enterprise["people"]}
        problems = self._check(enterprise["assets"])
        if problems:
            raise ValueError("Bad company data:\n  " + "\n  ".join(problems))
        self.assets = {p["asset_id"]: {**p, **enterprise["assets"][p["asset_id"]]} for p in self.profiles}

    def _check(self, context):
        ids = [p.get("asset_id") for p in self.profiles]
        problems = [f"{p.get('asset_id')}: {x}" for p in self.profiles
                    for x in schema_problems(p, "asset_profile.schema.json")]
        problems += [f"{i}: listed twice" for i in sorted({str(i) for i in ids if ids.count(i) > 1})]
        problems += [f"{i}: missing from data/enterprise.json" for i in ids if i not in context]
        problems += [f"{u}: unknown role {p['role']}" for u, p in self.people.items() if p["role"] not in ROLES]
        for asset_id, extra in context.items():
            if asset_id not in ids:
                problems.append(f"{asset_id}: missing from shared/mock/assets.json")
            if self.people.get(extra["owner"], {}).get("role") != "risk_owner":
                problems.append(f"{asset_id}: owner {extra['owner']} is not a risk owner")
            problems += [f"{asset_id}: depends on unknown asset {d}" for d in extra["depends_on"] if d not in ids]
        return problems
