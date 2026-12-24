"""Blue's web gateway in front of the shop: the sensor and the place where Blue's decisions take effect.

For every request, in this order:
  1. a source address that is banned on the firewall is refused          (SOAR block_ip)
  2. a request that matches a virtual patch that is switched on is refused   (M07-04)
  3. everything else reaches the shop
and one line with the evidence is written to gateway.jsonl. Passwords and session tokens are never written.
"""
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from loop import shop as target
from pipeline import waf

_PASSWORD = re.compile(r'("password"\s*:\s*")(?:[^"\\]|\\.)*"')


class Gateway:
    def __init__(self, shop, log_file, banned=()):
        """banned: the live list of the (mock) FortiGate, so a ban works here the moment the firewall accepts it."""
        self.shop, self.log_file, self.banned = shop, log_file, banned
        self.log_id = uuid.uuid4()
        self.patches, self.events, self._lock = set(), [], threading.Lock()
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
                status, answer, rule = gateway.decide(self.client_address[0], self.command, self.path, body, self.headers)
                data = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                if rule:
                    self.send_header("X-Blocked-By", rule)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _serve

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def decide(self, src_ip, method, path, body, headers):
        """Returns (status, answer, what blocked it or None) and logs the request."""
        request = f"{method} {path} {body}".strip()
        rule = None
        if src_ip in self.banned:
            rule = "FIREWALL-BAN"
        else:
            matched = waf.check(request)
            rule = matched if matched in self.patches else None
        if rule:
            status, answer = 403, {"error": f"request blocked by {rule}"}
        else:
            token = headers.get("Authorization", "").removeprefix("Bearer ")
            status, answer = self.shop.handle(method, path, target.as_json(body), token)
        self._log(src_ip, path, request, status, rule, headers)
        return status, answer, rule

    def _log(self, src_ip, path, request, status, rule, headers):
        with self._lock:
            event = {
                "event_id": f"evt-{len(self.events) + 1:06d}",
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "src_ip": src_ip,
                "host_id": next((a for p, a in target.ROUTES.items() if path.startswith(p)), None),
                "request": _PASSWORD.sub(r'\1***"', request)[:500], "status": status, "blocked_by": rule,
                # API-02, used only to link and score, never to detect (DEP-02)
                "exercise_run_id": headers.get("X-Exercise-Run-ID"), "attack_stage": headers.get("X-Attack-Stage"),
            }
            self.events.append(event)
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")

    def close(self):
        self.server.shutdown()
        self.server.server_close()
