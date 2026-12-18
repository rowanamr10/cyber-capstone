"""
State store (memory) for the Software Security (CNC 418) Red Team agent. SRS M03-01.

The agent forgets everything between LLM calls, so this SQLite database is its memory:
  - endpoints   : every URL/parameter discovered during recon
  - credentials : cookies, JWTs, CSRF tokens, labelled (e.g. "user_a")
  - attempts    : every payload tried, its result, and a hash to stop repeats (M03-04)
  - chain_links : the verified steps of an attack chain, in order (M03-03)

Secrets (token values) stay in this database. The LLM only ever sees labels,
through summary_for_llm(), never the raw tokens.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS endpoints (
    id            INTEGER PRIMARY KEY,
    run_id        TEXT NOT NULL,
    method        TEXT NOT NULL,
    url           TEXT NOT NULL,
    params        TEXT NOT NULL DEFAULT '[]',   -- JSON list of parameter names
    source        TEXT,                         -- how it was found: crawl, openapi, js, ...
    discovered_at TEXT NOT NULL,
    UNIQUE (run_id, method, url)
);
CREATE TABLE IF NOT EXISTS credentials (
    id          INTEGER PRIMARY KEY,
    run_id      TEXT NOT NULL,
    label       TEXT NOT NULL,                  -- e.g. user_a, user_b, admin
    kind        TEXT NOT NULL,                  -- cookie | jwt | csrf | basic
    value       TEXT NOT NULL,
    obtained_at TEXT NOT NULL,
    UNIQUE (run_id, label, kind)
);
CREATE TABLE IF NOT EXISTS attempts (
    id           INTEGER PRIMARY KEY,
    run_id       TEXT NOT NULL,
    module       TEXT NOT NULL,                 -- web | logic | llm | api
    endpoint     TEXT NOT NULL,
    param        TEXT,
    payload      TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    outcome      TEXT NOT NULL,                 -- verified | failed | blocked | error
    status_code  INTEGER,
    note         TEXT,                          -- short reason, e.g. "403 WAF signature"
    tried_at     TEXT NOT NULL,
    UNIQUE (run_id, payload_hash)
);
CREATE TABLE IF NOT EXISTS chain_links (
    id          INTEGER PRIMARY KEY,
    run_id      TEXT NOT NULL,
    step        INTEGER NOT NULL,
    description TEXT NOT NULL,
    cwe_id      TEXT NOT NULL,
    evidence    TEXT NOT NULL,
    unlocks     TEXT,                           -- what this step gives the next one
    UNIQUE (run_id, step)
);
"""

OUTCOMES = {"verified", "failed", "blocked", "error"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def payload_hash(endpoint: str, param: str | None, payload: str) -> str:
    """Same endpoint + parameter + payload always gives the same hash."""
    raw = f"{endpoint}|{param or ''}|{payload}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class StateStore:
    def __init__(self, run_id: str, db_path: str | Path = "agent_state.db"):
        self.run_id = run_id
        self.db = sqlite3.connect(db_path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # ---- endpoints ------------------------------------------------------
    def add_endpoint(self, method: str, url: str, params=(), source: str = "crawl") -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO endpoints (run_id, method, url, params, source, discovered_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (self.run_id, method.upper(), url, json.dumps(list(params)), source, _now()),
        )
        self.db.commit()

    def endpoints(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT method, url, params, source FROM endpoints WHERE run_id = ?", (self.run_id,)
        ).fetchall()
        return [{**dict(r), "params": json.loads(r["params"])} for r in rows]

    # ---- credentials ----------------------------------------------------
    def save_credential(self, label: str, kind: str, value: str) -> None:
        self.db.execute(
            "INSERT INTO credentials (run_id, label, kind, value, obtained_at) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT (run_id, label, kind) DO UPDATE SET value = excluded.value,"
            " obtained_at = excluded.obtained_at",
            (self.run_id, label, kind, value, _now()),
        )
        self.db.commit()

    def get_credential(self, label: str, kind: str) -> str | None:
        row = self.db.execute(
            "SELECT value FROM credentials WHERE run_id = ? AND label = ? AND kind = ?",
            (self.run_id, label, kind),
        ).fetchone()
        return row["value"] if row else None

    # ---- attempts -------------------------------------------------------
    def already_tried(self, endpoint: str, param: str | None, payload: str) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM attempts WHERE run_id = ? AND payload_hash = ?",
            (self.run_id, payload_hash(endpoint, param, payload)),
        ).fetchone()
        return row is not None

    def record_attempt(self, module, endpoint, param, payload, outcome,
                       status_code=None, note=None) -> bool:
        """Save an attempt. Returns False (and saves nothing) if it is a repeat."""
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {sorted(OUTCOMES)}")
        cur = self.db.execute(
            "INSERT OR IGNORE INTO attempts (run_id, module, endpoint, param, payload,"
            " payload_hash, outcome, status_code, note, tried_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self.run_id, module, endpoint, param, payload,
             payload_hash(endpoint, param, payload), outcome, status_code, note, _now()),
        )
        self.db.commit()
        return cur.rowcount == 1

    def failed_attempts(self, endpoint: str | None = None, limit: int = 10) -> list[dict]:
        sql = "SELECT module, endpoint, param, payload, status_code, note FROM attempts" \
              " WHERE run_id = ? AND outcome IN ('failed', 'blocked')"
        args = [self.run_id]
        if endpoint:
            sql += " AND endpoint = ?"
            args.append(endpoint)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    # ---- attack chain ---------------------------------------------------
    def add_chain_link(self, description, cwe_id, evidence, unlocks=None) -> int:
        """Append a VERIFIED step to the chain. Returns its step number."""
        step = self.db.execute(
            "SELECT COALESCE(MAX(step), 0) + 1 FROM chain_links WHERE run_id = ?", (self.run_id,)
        ).fetchone()[0]
        self.db.execute(
            "INSERT INTO chain_links (run_id, step, description, cwe_id, evidence, unlocks)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (self.run_id, step, description, cwe_id, evidence, unlocks),
        )
        self.db.commit()
        return step

    def chain(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT step, description, cwe_id, evidence, unlocks FROM chain_links"
            " WHERE run_id = ? ORDER BY step", (self.run_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ---- what the LLM is allowed to see ---------------------------------
    def summary_for_llm(self, max_failed: int = 10, max_payload_chars: int = 80) -> dict:
        """
        A short, safe summary to put in the LLM prompt (answers SRS OQ-02):
        - token LABELS only, never token values
        - only the last few failed attempts, payloads cut short
        so the prompt stays small even after hundreds of requests.
        """
        labels = self.db.execute(
            "SELECT DISTINCT label, kind FROM credentials WHERE run_id = ?", (self.run_id,)
        ).fetchall()
        failed = self.failed_attempts(limit=max_failed)
        for f in failed:
            f["payload"] = f["payload"][:max_payload_chars]
        counts = dict(self.db.execute(
            "SELECT outcome, COUNT(*) FROM attempts WHERE run_id = ? GROUP BY outcome",
            (self.run_id,),
        ).fetchall())
        return {
            "endpoints": self.endpoints(),
            "credentials_available": [f"{r['label']}:{r['kind']}" for r in labels],
            "attempt_counts": counts,
            "recent_failures": failed,
            "chain_so_far": [
                {"step": c["step"], "description": c["description"], "unlocks": c["unlocks"]}
                for c in self.chain()
            ],
        }

    def close(self) -> None:
        self.db.close()
