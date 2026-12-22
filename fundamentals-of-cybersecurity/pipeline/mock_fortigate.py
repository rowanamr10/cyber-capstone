"""A tiny fake FortiGate for the lab: accepts the two ban API calls and remembers who is banned."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def start():
    """Start on a free local port. Returns (server, base_url, banned_set)."""
    banned = set()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            ips = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["ip_addresses"]
            if self.path.endswith("/add_users/"):
                banned.update(ips)
            elif self.path.endswith("/clear_users/"):
                banned.difference_update(ips)
            else:
                return self.send_error(404)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}", banned
