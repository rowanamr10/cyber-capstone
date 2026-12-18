"""
Out-of-band (OOB) listener for the Software Security (CNC 418) agent. SRS M04-02.

A small HTTP server bound to 127.0.0.1 that records callbacks tagged with a
unique token. It is how we deterministically prove two "blind" vulnerabilities,
where the response body shows nothing:

  - Blind SSRF: we ask the target to fetch  http://<listener>/cb?t=<token>.
    If the token arrives here, the target really made the outbound request.
  - XSS: our payload runs fetch('http://<listener>/cb?t=<token>') in the page.
    If the token arrives here, the injected JavaScript really executed.

It only ever binds to 127.0.0.1, so it stays inside the lab.
"""

import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs


class OOBListener:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._hits: dict[str, dict] = {}
        self._event: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        listener = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                q = parse_qs(urlsplit(self.path).query)
                token = (q.get("t") or [""])[0]
                listener._record(token, self.path, dict(self.headers))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass  # keep the console quiet

        self._server = ThreadingHTTPServer((host, port), Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def new_token(self) -> str:
        token = uuid.uuid4().hex[:16]
        with self._lock:
            self._event[token] = threading.Event()
        return token

    def callback_url(self, token: str) -> str:
        return f"{self.url}/cb?t={token}"

    def _record(self, token, path, headers) -> None:
        with self._lock:
            self._hits[token] = {"path": path, "headers": headers}
            ev = self._event.get(token)
        if ev:
            ev.set()

    def was_hit(self, token: str) -> bool:
        with self._lock:
            return token in self._hits

    def wait_for(self, token: str, timeout: float = 5.0) -> bool:
        with self._lock:
            ev = self._event.get(token)
        return ev.wait(timeout) if ev else self.was_hit(token)

    def hit(self, token: str) -> dict | None:
        with self._lock:
            return self._hits.get(token)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
