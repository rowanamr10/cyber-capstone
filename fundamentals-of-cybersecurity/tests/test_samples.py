"""Step 2.1 checks: the unified event schema and the raw sample logs exist and load."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_event_schema_loads_and_has_required_fields():
    schema = json.loads((ROOT / "schemas" / "event.schema.json").read_text(encoding="utf-8"))
    for field in ["event_id", "timestamp_utc", "source_type", "event_type", "host_id", "raw_log"]:
        assert field in schema["required"]
    assert "exercise_run_id" in schema["properties"]  # kept for scoring, stripped before ML


def test_one_raw_sample_per_source():
    raw = ROOT / "samples" / "raw"
    for name in ["fortigate.txt", "cisco_asa.txt", "windows_security.jsonl", "linux_auth.txt", "linux_audit.txt"]:
        text = (raw / name).read_text(encoding="utf-8").strip()
        assert text, f"{name} is empty"


def test_windows_sample_is_valid_jsonl():
    for line in (ROOT / "samples" / "raw" / "windows_security.jsonl").read_text(encoding="utf-8").splitlines():
        assert "EventID" in json.loads(line)
