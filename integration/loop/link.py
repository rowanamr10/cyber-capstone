"""The connection of one system to GRC. It keeps working when GRC does not (SRS E08-01).

  profiles  GRC does not answer -> the last known asset profiles are used, marked with their time
  messages  every message is first written to a file on disk, then sent in order
              201 or 200           taken out of the queue
              422                  put aside with the reason, so one bad message never blocks the good ones
              no answer or 5xx     stays in the queue for the next try
Sending twice is safe, because GRC recognises the ids. So a message can arrive late or twice, but it is never lost.
"""
import json
import time
from datetime import datetime, timezone

import httpx

from grc.registry import schema_problems, write_json


class NoContext(RuntimeError):
    """GRC does not answer and there are no known profiles: the scope and the critical systems are unknown."""


def _read(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


class Link:
    def __init__(self, name, client, grc_url, folder):
        """client: anything with get(url) and post(url, json=...). Red gives its ScopedClient, so its allowlist still applies."""
        self.client, self.grc_url = client, grc_url
        self.cache_file, self.queue_file = folder / f"{name}_assets.json", folder / f"{name}_queue.json"
        self.stale_since = None  # the time of the profiles, when they are not fresh
        queue = _read(self.queue_file, {"waiting": [], "refused": []})  # a restart continues where we stopped
        self.waiting, self.refused = queue["waiting"], queue["refused"]

    def assets(self):
        """API-01, or the last known profiles."""
        try:
            answer = self.client.get(self.grc_url + "/api/v1/assets/profile")
            answer.raise_for_status()
            assets = answer.json()
            if not assets or any(schema_problems(a, "asset_profile.schema.json") for a in assets):
                raise ValueError("the profiles do not follow the contract")
        except (httpx.HTTPError, ValueError, TypeError) as error:
            known = _read(self.cache_file, None)
            if not known:
                raise NoContext(f"GRC gave no usable profiles and there are no saved ones: {error}") from error
            self.stale_since = known["utc"]
            return known["assets"]
        self.stale_since = None
        write_json(self.cache_file, {"utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "assets": assets})
        return assets

    def send(self, kind, records):
        """kind: findings or incidents. Returns what happened, see flush()."""
        self.waiting += [{"kind": kind, "record": r} for r in records]
        self._save()
        return self.flush()

    def flush(self):
        """One try to empty the queue. Returns {"answers": [...], "refused": [...], "waiting": how many}."""
        answers, refused = [], []
        while self.waiting:
            message = self.waiting[0]
            try:
                answer = self.client.post(f"{self.grc_url}/api/v1/{message['kind']}", json=message["record"])
            except httpx.HTTPError:
                break
            if answer.status_code >= 500:
                break
            self.waiting.pop(0)
            if answer.status_code in (200, 201):
                answers.append(answer.json())
            else:
                refused.append({**message, "why": f"HTTP {answer.status_code} {answer.text[:300]}"})
                self.refused.append(refused[-1])
            self._save()
        return {"answers": answers, "refused": refused, "waiting": len(self.waiting)}

    def deliver(self, pauses=(0.5, 1, 2)):
        """Try again with longer and longer pauses. Returns the last result."""
        result = self.flush()
        for pause in pauses:
            if not result["waiting"]:
                break
            time.sleep(pause)
            result = self.flush()
        return result

    def _save(self):
        write_json(self.queue_file, {"waiting": self.waiting, "refused": self.refused})
