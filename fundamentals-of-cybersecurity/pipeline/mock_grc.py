"""A tiny fake GRC platform until the real one exists: serves API-01 and accepts API-04."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pipeline.grc import ASSETS, schema_problems


def start(assets=None):
    """Start on a free local port. Returns (server, base_url, incidents_by_id)."""
    assets = assets or json.loads(ASSETS.read_text(encoding="utf-8"))
    incidents = {}

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path != "/api/v1/assets/profile":
                return self._reply(404, {})
            self._reply(200, assets)

        def do_POST(self):
            record = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/api/v1/incidents":
                return self._reply(404, {})
            problems = schema_problems(record, "incident.schema.json")
            if problems:
                return self._reply(422, {"problems": problems})
            status = 200 if record["incident_id"] in incidents else 201  # same id = update, not a new one
            incidents[record["incident_id"]] = record
            self._reply(status, {"incident_id": record["incident_id"]})

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}", incidents
