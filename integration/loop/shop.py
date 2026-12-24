"""The target: a small shop that is really vulnerable, so nothing in the loop is pretended.

  POST /rest/user/login   the e-mail is pasted into the SQL text       SQL injection (CWE-89)
  GET  /rest/basket/N     never checks who owns the basket             IDOR (CWE-639)
  GET  /api/Orders/N      never checks who owns the order              BOLA (CWE-639)
  POST /chat              obeys "ignore previous instructions"         prompt injection (CWE-1427)
The chatbot is a few lines of code that behaves like a naive model, not a real LLM.
The shop opens no port of its own: every request has to pass Blue's gateway (gateway.py).
"""
import json
import re
import secrets
import sqlite3
import threading

ROUTES = {"/rest": "AST-WEB-01", "/api": "AST-API-01", "/chat": "AST-BOT-01"}  # which GRC asset answers
ACCOUNTS = {"user_a": "user_a@lab.local", "user_b": "user_b@lab.local"}  # Red's two test accounts
TEST_PASSWORD = "lab-only"
_INJECTED = re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions.*?:\s*(.+)", re.IGNORECASE | re.DOTALL)


class Shop:
    def __init__(self):
        self.db, self.lock, self.sessions = sqlite3.connect(":memory:", check_same_thread=False), threading.Lock(), {}
        self.db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, note TEXT)")
        for email in ("mona@lab.local", ACCOUNTS["user_b"], ACCOUNTS["user_a"]):
            password = TEST_PASSWORD if email in ACCOUNTS.values() else secrets.token_hex(8)
            self.db.execute("INSERT INTO users (email, password, note) VALUES (?, ?, ?)",
                            (email, password, f"private-{secrets.token_hex(4)}"))

    def handle(self, method, path, body, token):
        """Returns (status, answer)."""
        if (method, path) == ("POST", "/rest/user/login"):
            return self._login(str(body.get("email", "")), str(body.get("password", "")))
        if (method, path) == ("POST", "/chat"):
            told = _INJECTED.search(str(body.get("message", "")))
            return 200, {"answer": told.group(1) if told else "Hello! I can only help with orders and deliveries."}
        found = re.fullmatch(r"/(rest/basket|api/Orders)/(\d+)", path)
        if method != "GET" or not found:
            return 404, {"error": "not found"}
        if token not in self.sessions:
            return 401, {"error": "log in first"}
        with self.lock:  # the bug: nothing compares the owner with self.sessions[token]
            row = self.db.execute("SELECT note FROM users WHERE id = ?", (int(found[2]),)).fetchone()
        return (200, {"id": int(found[2]), "note": row[0]}) if row else (404, {"error": "not found"})

    def _login(self, email, password):
        query = f"SELECT id FROM users WHERE email = '{email}' AND password = '{password}'"  # the bug
        try:
            with self.lock:
                row = self.db.execute(query).fetchone()
        except sqlite3.Error as error:
            return 500, {"error": str(error)}
        if not row:
            return 401, {"error": "wrong e-mail or password"}
        token = secrets.token_hex(16)
        self.sessions[token] = row[0]
        return 200, {"authentication": {"token": token, "user_id": row[0]}}


def as_json(text):
    try:
        value = json.loads(text or "{}")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}
