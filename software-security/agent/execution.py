"""
Execution layer for the Software Security (CNC 418) Red Team agent.

This is the ONLY module allowed to send network traffic to a target.
Every request passes three checks before any socket is opened:

  1. Hard-coded target allowlist (SRS M04-01)
  2. Request budget and rate limit       (SRS M03-04)
  3. Exercise tagging headers           (SRS M01-03 / API-02)

Every request, allowed or blocked, is written to an audit log.
"""

import ipaddress
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

# ---------------------------------------------------------------------------
# 1. HARD-CODED ALLOWLIST
# These are constants on purpose: they are not read from .env, a config file,
# or the LLM, so nothing at runtime can widen the scope.
# Only IP addresses (and the literal name "localhost") are accepted, so a
# hostname can never be resolved by DNS to an outside address.
# ---------------------------------------------------------------------------
ALLOWED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),     # this laptop
    ipaddress.ip_network("172.20.0.0/24"),   # Docker lab network "redlab"
)
ALLOWED_HOSTNAMES = frozenset({"localhost"})
ALLOWED_SCHEMES = frozenset({"http", "https"})


class OutOfScopeError(Exception):
    """Raised when a request targets something outside the allowlist."""


class BudgetExceededError(Exception):
    """Raised when the run has used up its request budget."""


def check_scope(url: str) -> None:
    """Raise OutOfScopeError unless the URL points inside the lab."""
    parts = urlsplit(url)
    if parts.scheme not in ALLOWED_SCHEMES:
        raise OutOfScopeError(f"scheme '{parts.scheme}' not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise OutOfScopeError("no host in URL")
    if host in ALLOWED_HOSTNAMES:
        return
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise OutOfScopeError(f"hostname '{host}' not allowed; use a lab IP address")
    if not any(ip in net for net in ALLOWED_NETWORKS):
        raise OutOfScopeError(f"{ip} is outside the lab allowlist")


class ScopedClient:
    """HTTP client that every attack module must use."""

    def __init__(
        self,
        exercise_run_id: str | None = None,
        max_requests: int = 500,
        min_interval_sec: float = 0.2,      # at most 5 requests per second
        audit_log: str | Path = "audit_log.jsonl",
        transport: httpx.BaseTransport | None = None,   # tests pass a fake one
    ):
        self.exercise_run_id = exercise_run_id or str(uuid.uuid4())
        self.max_requests = max_requests
        self.min_interval_sec = min_interval_sec
        self.audit_log = Path(audit_log)
        self.sent = 0
        self._last_sent = 0.0
        self._http = httpx.Client(
            transport=transport,
            follow_redirects=False,   # a redirect could point outside the lab
            trust_env=False,          # ignore proxy settings from the system
            timeout=10.0,
        )

    def request(self, method: str, url: str, stage: int = 1, **kwargs) -> httpx.Response:
        try:
            check_scope(url)
            if self.sent >= self.max_requests:
                raise BudgetExceededError(f"request budget of {self.max_requests} used up")
        except (OutOfScopeError, BudgetExceededError) as exc:
            self._log(method, url, stage, status="BLOCKED", reason=str(exc))
            raise

        wait = self.min_interval_sec - (time.monotonic() - self._last_sent)
        if wait > 0:
            time.sleep(wait)

        headers = dict(kwargs.pop("headers", None) or {})
        headers["X-Exercise-Run-ID"] = self.exercise_run_id
        headers["X-Attack-Stage"] = str(stage)

        response = self._http.request(method, url, headers=headers, **kwargs)
        self._last_sent = time.monotonic()
        self.sent += 1
        self._log(method, url, stage, status=response.status_code)
        return response

    def get(self, url: str, stage: int = 1, **kwargs) -> httpx.Response:
        return self.request("GET", url, stage, **kwargs)

    def post(self, url: str, stage: int = 1, **kwargs) -> httpx.Response:
        return self.request("POST", url, stage, **kwargs)

    def close(self) -> None:
        self._http.close()

    def _log(self, method, url, stage, status, reason=None) -> None:
        entry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "exercise_run_id": self.exercise_run_id,
            "stage": stage,
            "method": method,
            "url": url,
            "status": status,
        }
        if reason:
            entry["reason"] = reason
        with self.audit_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
