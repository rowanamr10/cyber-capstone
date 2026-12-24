"""A stand-in for the LLM provider, so a timeout can be shown without a key. It speaks the format of the Claude API."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeProvider:
    def __init__(self):
        self.mode = "slow"  # slow: no answer in time, good: a correct summary, invents: cites an event that does not exist
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if provider.mode == "slow":
                    time.sleep(1.5)
                facts = json.loads(asked["messages"][0]["content"])
                event = "evt-999999" if provider.mode == "invents" else facts["evidence_log_lines"][0]["event_id"]
                text = json.dumps({"summary": f"The requests on {facts['incident']['target_asset']} carry an attack, see {event}.",
                                   "cited_event_ids": [event], "mitre_technique_ids": facts["incident"]["techniques"]})
                data = json.dumps({"id": "msg_fake", "type": "message", "role": "assistant", "model": asked["model"],
                                   "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "stop_sequence": None,
                                   "usage": {"input_tokens": 0, "output_tokens": 0}}).encode()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass  # the caller did not wait

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
