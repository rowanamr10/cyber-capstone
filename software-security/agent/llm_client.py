"""
LLM client for the Software Security (CNC 418) agent.

The LLM is a PLANNER only (SRS A-03): it suggests which targets/vectors to try
first. It never decides whether a vulnerability exists -- that is the verifier's
job. So the whole agent must work even with no LLM available: when there is no
API key, this client runs in OFFLINE mode and the planner falls back to a
deterministic heuristic (see agent/planner.py).

Default model: claude-opus-5-5 (override with RED_LLM_MODEL in .env).
The key is read from ANTHROPIC_API_KEY (loaded from .env, never committed).
"""

import os


class LLMClient:
    def __init__(self, model: str | None = None, api_key: str | None = None):
        self.model = model or os.getenv("RED_LLM_MODEL", "claude-opus-5-5")
        self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY")
        self._client = None
        if self.api_key:
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=self.api_key, timeout=30, max_retries=1)
            except ImportError:
                self._client = None  # library missing -> stay offline

    @property
    def online(self) -> bool:
        return self._client is not None

    def complete(self, system: str, user: str, max_tokens: int = 1024) -> str:
        """Return the model's text, or '' in offline mode / on any error."""
        if not self.online:
            return ""
        try:
            resp = self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        except Exception:
            return ""  # the planner falls back to the heuristic
