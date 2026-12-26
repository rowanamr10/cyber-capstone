"""One page for the three projects: their status, the trace of the last run, and buttons for the runs and the Docker lab.

Nothing is decided or computed here. The runs are the same classes as run_loop.py, run_round.py and run_ops.py, the lab
attacks are the projects' own commands, and the page shows the files that they wrote. One job runs at a time.
"""
import json
import threading
from datetime import datetime, timezone

import dashboard as blue_dashboard  # fundamentals-of-cybersecurity/dashboard.py
import httpx
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from loop import BLUE, GRC, RED, ROOT
from loop.lab import Lab
from loop.ops import Ops
from loop.round import Round
from loop.scenario import Scenario, start_grc, stop_grc

RUNS = {  # button -> (start of the folder name, how to run it)
    "loop": ("", lambda out, url, ask, show: Scenario(out, url, ask, show=show).run()),
    "round": ("round_", lambda out, url, ask, show: Round(out, url, show=show).run()),
    "ops": ("ops_", lambda out, url, ask, show: Ops(out, url, show=show).run()),
}


def read(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


class Console:
    def __init__(self, out=ROOT / "out", lab=None):
        self.out, self.lab = out, lab or Lab(out)
        self.current = threading.Lock()  # held while the page reads the current run, so its GRC is not stopped meanwhile
        self.lock, self.answered, self.answer = threading.Lock(), threading.Event(), ""
        self.job = {"name": None, "running": False, "failed": False, "question": None, "lines": []}
        self.grc = self.grc_url = self.folder = None
        done = sorted(out.glob("*/trace.html"), key=lambda p: p.stat().st_mtime)
        if done:  # show the newest finished run, with the GRC evidence of that run
            self.folder = done[-1].parent
            self.grc, self.grc_url = start_grc(self.folder / "grc")

    def show(self, text):
        self.job["lines"].extend(str(text).strip("\n").split("\n"))

    def ask(self, question):
        """Called by the run: waits until the person answers on the page."""
        self.answered.clear()
        self.job["question"] = question
        self.answered.wait()
        self.job["question"] = None
        return self.answer

    def reply(self, name):
        if not self.job["question"] or self.answered.is_set():
            raise HTTPException(409, "nothing is waiting for an answer")
        self.answer = name.strip()
        self.answered.set()

    def start(self, name):
        work = (lambda: self._run(name)) if name in RUNS else self.lab.jobs(self.show).get(name)
        if not work:
            raise HTTPException(404, "unknown job")
        with self.lock:
            if self.job["running"]:
                raise HTTPException(409, "another job is still running")
            self.job = {"name": name, "running": True, "failed": False, "question": None, "lines": []}
        threading.Thread(target=self._work, args=(work,), daemon=True).start()

    def _work(self, work):
        try:
            work()
            self.show("Finished.")
        except Exception as error:  # shown on the page: a failed run must never look like a good one
            self.job["failed"] = True
            self.show(f"FAILED: {error}")
        finally:
            self.job["running"] = False

    def _run(self, name):
        prefix, run = RUNS[name]
        folder = self.out / f"{prefix}{datetime.now(timezone.utc):%Y-%m-%d_%H%M%S}"
        (folder / "grc").mkdir(parents=True)
        self.show("Starting GRC ...")
        server, url = start_grc(folder / "grc")
        try:
            run(folder, url, self.ask, self.show)
        except BaseException:
            stop_grc(server)
            raise
        self._switch(server, url, folder)

    def _switch(self, server, url, folder):
        with self.current:
            old, self.grc, self.grc_url, self.folder = self.grc, server, url, folder
        if old:
            stop_grc(old)

    def state(self):
        with self.current:
            return self._state()

    def _state(self):
        folder, evaluation = self.folder, read(BLUE / "out" / "evaluation.json", {})
        evidence = read(folder / "grc" / "live.json", {}) if folder else {}
        # Blue sends its own incidents and the re-test of every Red finding: only the first kind is an incident here
        records = read(folder / "incidents_api04.json", []) if folder else []
        juice_shop = sorted(self.out.glob("lab_red_*/run_summary.json"))
        return {
            "job": self.job,
            "run": folder.name if folder else None,
            "red": {"findings": evidence.get("findings", []), "alone": read(RED / "out" / "run_summary.json", None),
                    "juice_shop": read(juice_shop[-1], None) if juice_shop else None},
            "blue": {"incidents": [i for i in records if not i["explanation"].startswith("Red finding")],
                     "actions": read(folder / "soar_actions.json", []) if folder else [],
                     "retest": read(folder / "virtual_patches.json", []) if folder else [],
                     "alone": evaluation.get("test", {}).get("hybrid"),
                     "page": (BLUE / "out" / "incidents.jsonl").exists()},
            "grc": {"url": self.grc_url,
                    "risks": httpx.get(self.grc_url + "/api/v1/risks/live", trust_env=False).json() if self.grc_url else []},
            "ops": read(folder / "ops.json", None) if folder else None,
            "lab": self.lab.status(),
        }

    def close(self):
        if self.grc:
            stop_grc(self.grc)


def create_app(console):
    app = FastAPI(title="Integrated platform", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def only_our_page(request: Request, call_next):
        """Another website cannot send this header, so it cannot press our buttons."""
        if request.method == "POST" and request.headers.get("x-dashboard") != "1":
            return HTMLResponse("use the buttons of the dashboard", 403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/")
    def page():
        return FileResponse(ROOT / "web" / "index.html")

    @app.get("/app.js")
    def script():
        return FileResponse(ROOT / "web" / "app.js")

    @app.get("/style.css")
    def style():
        return FileResponse(GRC / "web" / "style.css")  # the same look as the GRC dashboard

    @app.get("/trace")
    def trace():
        if not console.folder:
            raise HTTPException(404, "no run yet")
        return FileResponse(console.folder / "trace.html")

    @app.get("/blue")
    def blue():
        if not (BLUE / "out" / "incidents.jsonl").exists():
            raise HTTPException(404, "run triage.py, respond.py and export.py in fundamentals-of-cybersecurity first")
        return HTMLResponse(blue_dashboard.build(BLUE / "out"))

    @app.get("/api/state")
    def state():
        return console.state()

    @app.post("/api/jobs/{name}", status_code=202)
    def start(name: str):
        console.start(name)
        return {"started": name}

    @app.post("/api/answer")
    def answer(name: str = Body("", embed=True)):
        console.reply(name)
        return {"approved": bool(name.strip())}

    return app
