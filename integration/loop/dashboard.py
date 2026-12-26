"""The platform: one web application over the three projects, on one register.

  /api/v1/...   the GRC API of it-security-risk-management, the same running application that Red and Blue send to
  /api/...      sign-in, exercises, Docker lab, and what people change (loop/register.py)
  /             the pages in web/

The exercises are the same classes as run_loop.py, run_round.py and run_ops.py, the lab attacks are the projects' own
commands. What they prove goes over API-03 and API-04 into the register that every page reads. One job runs at a time.
"""
import json
import mimetypes
import re
import threading
import uuid
from datetime import datetime, timezone

import dashboard as blue_dashboard  # fundamentals-of-cybersecurity/dashboard.py
import httpx
from fastapi import Body, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, SecretStr, StrictInt
from starlette.middleware.trustedhost import TrustedHostMiddleware

from grc.api import refusals
from grc.ingest import MAX_BYTES
from grc.risk import AREAS
from loop import BLUE, GRC, ROOT
from loop.access import COOKIE, OPEN, Access, action_for
from loop.lab import Lab
from loop.ops import Ops
from loop.rbac import MAY
from loop.register import Register
from loop.round import Round
from loop.scenario import Scenario, start_grc, stop_grc
from pipeline import grc as blue_grc

mimetypes.add_type("text/javascript", ".js")  # some Windows computers say text/plain, and the browser refuses that

RUNS = {  # job -> (start of the folder name, how to run it)
    "loop": ("loop_", lambda out, url, ask, show: Scenario(out, url, ask, show=show).run()),
    "round": ("round_", lambda out, url, ask, show: Round(out, url, show=show).run()),
    "ops": ("ops_", lambda out, url, ask, show: Ops(out, url, show=show).run()),
}
RUN_NAME = re.compile(r"(loop_|round_|ops_|drill_|)\d{4}-\d\d-\d\d_\d{6}")


def read(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def lines(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


class Console:
    """The running platform: the register, the people and the job that runs now."""

    def __init__(self, out=ROOT / "out", lab=None):
        self.out, self.lab, self.folder = out, lab or Lab(out), out / "platform"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.lock, self.answered, self.answer = threading.Lock(), threading.Event(), ""
        self.job = {"name": None, "running": False, "failed": False, "question": None, "lines": []}
        self.server, self.grc_url = start_grc(self.folder)
        self.grc = self.server.config.app
        self.parts = self.grc.state.parts
        self.access = Access(self.parts.compliance.registry.people, self.folder)
        self.register = Register(self.parts, self.folder)

    # ---- jobs ----

    def show(self, text):
        self.job["lines"].extend(str(text).strip("\n").split("\n"))

    def ask(self, question):
        """Called by the run: waits until a person who may approve answers on the page."""
        self.answered.clear()
        self.job["question"] = question
        self.answered.wait()
        self.job["question"] = None
        return self.answer

    def reply(self, name):
        """name: the person who approves, "" = refused."""
        if not self.job["question"] or self.answered.is_set():
            raise HTTPException(409, "nothing is waiting for an answer")
        self.answer = name
        self.answered.set()

    def start(self, name):
        jobs = {**{n: lambda n=n: self._run(n) for n in RUNS}, **self.lab.jobs(self.show),
                "lab_red": self._lab_red, "lab_blue": self._lab_blue, "samples": self._samples}
        if name not in jobs:
            raise HTTPException(404, "unknown job")
        work = jobs[name]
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
        folder.mkdir(parents=True)
        run(folder, self.grc_url, self.ask, self.show)

    # ---- evidence from outside a run ----

    def _send(self, kind, records):
        """API-03 or API-04, like the two projects do it."""
        for record in records:
            answer = httpx.post(f"{self.grc_url}/api/v1/{kind}", json=record, trust_env=False)
            if answer.status_code >= 400:
                raise RuntimeError(f"the register refused a record: {answer.json()['detail']}")
        self.show(f"sent to the register: {len(records)} {kind}")

    def _samples(self):
        """The records of earlier lab runs that the GRC project ships."""
        for kind, name in (("findings", "red_findings"), ("incidents", "blue_incidents")):
            self._send(kind, read(GRC / "data" / "samples" / f"{name}.json", []))

    def _lab_red(self):
        out = self.lab.red(self.show)
        self._send("findings", read(out / "findings.json", []))

    def _lab_blue(self):
        self.lab.blue(self.show)
        by_asset = {}
        for action in read(BLUE / "out" / "live_actions.json", []):
            by_asset.setdefault(action["asset"], []).append(action)
        if not by_asset:
            raise RuntimeError("the attack ran but nothing was contained, so there is no incident to report")
        run_id, records = str(uuid.uuid4()), []  # our own exercise, not a stranger
        for asset_id, actions in by_asset.items():
            # the pipeline gives a growing attack a new id at every look: here it is one incident for each system
            incident = str(uuid.uuid5(uuid.UUID(run_id), asset_id))
            records.append(blue_grc.incident_record({
                "incident_id": incident, "exercise_run_id": run_id, "target_asset": asset_id,
                "techniques": list(dict.fromkeys(a["technique"] for a in actions)),
                "reasons": list(dict.fromkeys(why for a in actions for why in a["why"])),
                "detected_utc": min(a["alert_time"] for a in actions)}, [{**a, "incidents": [incident]} for a in actions]))
        self._send("incidents", records)

    # ---- what the pages read ----

    def state(self):
        return {"job": self.job, "lab": self.lab.status(), "organization": self.parts.compliance.registry.organization}

    def runs(self):
        """Every finished exercise, newest first."""
        rows = []
        for folder in self.out.iterdir():
            if RUN_NAME.fullmatch(folder.name) and (folder / "trace.html").exists():
                rows.append({"name": folder.name, "kind": folder.name.split("_")[0] if folder.name[0].isalpha() else "loop",
                             "utc": f"{folder.name[-17:-7]}T{folder.name[-6:-4]}:{folder.name[-4:-2]}:{folder.name[-2:]}Z"})
        return sorted(rows, key=lambda r: r["utc"], reverse=True)

    def run_details(self, name):
        row = next((r for r in self.runs() if r["name"] == name), None)
        if not row:
            raise HTTPException(404, "unknown run")
        folder = self.out / name
        return {**row, "journal": lines(folder / "journal.jsonl"), "actions": read(folder / "soar_actions.json", []),
                "retest": read(folder / "virtual_patches.json", []), "findings": read(folder / "findings.json", []),
                "ops": read(folder / "ops.json", None)}

    def detection(self):
        """The Blue pipeline on its own data: what it flagged and why, and the scores of its evaluation."""
        out = BLUE / "out"
        keep = ("incident_id", "target_asset", "severity", "confidence", "techniques", "reasons", "detected_utc", "src_ips")
        return {"incidents": [{k: i.get(k) for k in keep} | {"title": i.get("brief", {}).get("title"),
                               "evidence": len(i.get("evidence_event_ids", []))} for i in lines(out / "incidents.jsonl")],
                "evaluation": read(out / "evaluation.json", {}).get("test")}

    def close(self):
        stop_grc(self.server)


class Values(BaseModel):
    threat: StrictInt
    weakness: StrictInt
    impact: dict[str, StrictInt]
    reason: str

    def risk_values(self):
        return {"threat": self.threat, "weakness": self.weakness, "impact": {a: self.impact.get(a) for a in AREAS}}


class NewRisk(Values):
    title: str
    assets: list[str]
    controls: list[str] = []
    owner: str


class Plan(BaseModel):
    asset_id: str
    rto: StrictInt
    wrt: StrictInt
    data_copy: StrictInt
    reason: str


def create_app(console):
    app = FastAPI(title="Closed Loop", docs_url=None, redoc_url=None, openapi_url=None)
    access, parts, register = console.access, console.parts, console.register

    def refuse(status, text):
        return JSONResponse({"detail": text}, status)

    @app.middleware("http")
    async def check_everything(request: Request, call_next):
        """The host is checked by TrustedHost, then: our own page? who is it? may this role do it? Then the log."""
        path, change = request.url.path, request.method not in ("GET", "HEAD")
        if change and request.headers.get("x-dashboard") != "1":
            return refuse(403, "use the buttons of the platform")  # another website cannot send this header
        me = access.who(request.cookies.get(COOKIE))
        request.state.me = me
        if path.startswith("/api/") and path not in OPEN:
            if not me:
                return refuse(401, "sign in first")
            action = action_for(request.method, path)
            if not action or me["access"] not in MAY[action]:
                access.log(me["user_id"], me["access"], action or "unknown", "deny", f"{request.method} {path}")
                return refuse(403, f"{me['name']} may not do this. Allowed: {', '.join(MAY[action]) if action else 'nobody'}")
            if change and request.headers.get("content-type", "").startswith("application/json"):
                try:
                    message = json.loads(await request.body() or b"{}")
                except ValueError:
                    return refuse(422, "this is not JSON")
                if isinstance(message, dict) and message.get("by", me["user_id"]) != me["user_id"]:
                    access.log(me["user_id"], me["access"], action, "deny", f"{path} in the name of {str(message['by'])[:40]}")
                    return refuse(403, "you can only act in your own name")
            # the log of GRC gets the name from the session, not from the page
            request.scope["headers"] = [h for h in request.scope["headers"] if h[0] not in (b"x-person", b"x-workspace")] + [
                (b"x-person", me["user_id"].encode())]
        response = await call_next(request)
        if change and me and path.startswith("/api/") and path not in OPEN:
            access.log(me["user_id"], me["access"], action, "allow" if response.status_code < 400 else "refused by a rule",
                       f"{request.method} {path}")
        response.headers["Cache-Control"] = "no-cache"
        if not path.startswith(("/trace/", "/detection")):  # these two pages carry their own style inside
            response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.get("/")
    def page():
        return FileResponse(ROOT / "web" / "index.html")

    # ---- sign-in ----

    @app.get("/api/people")
    def people():
        return {"organization": parts.compliance.registry.organization, "people": list(access.people.values())}

    @app.get("/api/session")
    def session(request: Request):
        return request.state.me

    @app.post("/api/session")
    def sign_in(response: Response, person: str = Body(embed=True)):
        with refusals():
            response.set_cookie(COOKIE, access.sign_in(person), httponly=True, samesite="strict")
        return {"signed_in": person}

    @app.post("/api/signout")
    def sign_out(response: Response):
        response.delete_cookie(COOKIE)
        return {"signed_in": None}

    @app.get("/api/audit")
    def audit():
        intact, problem = access.ledger.verify()
        return {"rows": access.ledger.read()[::-1], "intact": intact, "problem": problem,
                "table": {action: list(roles) for action, roles in MAY.items()}}

    # ---- jobs ----

    @app.get("/api/state")
    def state():
        return console.state()

    @app.post("/api/jobs/{name}", status_code=202)
    def start(name: str):
        console.start(name)
        return {"started": name}

    @app.post("/api/answer")
    def answer(request: Request, approve: bool = Body(embed=True)):
        console.reply(request.state.me["name"] if approve else "")
        return {"approved": approve}

    @app.get("/api/runs")
    def runs():
        return console.runs()

    @app.get("/api/runs/{name}")
    def run_details(name: str):
        return console.run_details(name)

    @app.get("/trace/{name}")
    def trace(name: str):
        console.run_details(name)
        return FileResponse(console.out / name / "trace.html")

    @app.get("/api/detection")
    def detection():
        return console.detection()

    @app.get("/detection")
    def blue():
        if not (BLUE / "out" / "incidents.jsonl").exists():
            raise HTTPException(404, "run triage.py, respond.py and export.py in fundamentals-of-cybersecurity first")
        return HTMLResponse(blue_dashboard.build(BLUE / "out"))

    # ---- the register ----

    @app.get("/api/assets")
    def assets():
        return list(parts.compliance.registry.assets.values())

    @app.get("/api/controls")
    def controls():
        return list(parts.compliance.controls.values())

    @app.get("/api/evidence")
    def evidence():
        return {"findings": parts.live.findings, "incidents": parts.live.incidents}

    @app.get("/api/risks")
    def risks():
        return register.risks()

    @app.get("/api/methods")
    def methods():
        return {"methods": [{"method_id": m["method_id"], "name": m["name"]} for m in parts.register.methods.values()],
                "rows": parts.register.compare()}

    @app.post("/api/risks", status_code=201)
    def add_risk(request: Request, r: NewRisk):
        with refusals():
            return register.add(r.title, r.assets, r.controls, r.owner, r.risk_values(), request.state.me["user_id"], r.reason)

    @app.post("/api/risks/{risk_id}/assessment")
    def assess(request: Request, risk_id: str, v: Values):
        with refusals():
            return register.assess(risk_id, v.risk_values(), request.state.me["user_id"], v.reason)

    @app.post("/api/plans")
    def save_plan(request: Request, p: Plan):
        with refusals():
            return register.save_plan(p.asset_id, {"rto": p.rto, "wrt": p.wrt, "data_copy": p.data_copy},
                                      request.state.me["user_id"], p.reason)

    @app.get("/api/contracts")
    def contracts():
        return register.data["contracts"][::-1]

    @app.post("/api/contracts", status_code=201)
    def add_contract(request: Request, file: UploadFile = File(), supplier: str = Form(), asset_id: str = Form("")):
        with refusals():
            return register.add_contract(supplier, asset_id, file.filename, file.file.read(MAX_BYTES + 1), request.state.me["user_id"])

    @app.get("/api/signers")
    def signers():
        return list(read(parts.decisions.signers.path, {}))

    @app.post("/api/signers", status_code=201)
    def new_signer(request: Request, passphrase: SecretStr = Body(embed=True)):
        with refusals():
            parts.decisions.signers.register(request.state.me["user_id"], passphrase.get_secret_value())
        return {"key_of": request.state.me["user_id"]}

    @app.get("/api/policies")
    def policies():
        approved = parts.decisions.policy_approvals()
        return [{"policy_id": p["policy_id"], "title": p["title"], "approved": p["policy_id"] in approved}
                for p in parts.compliance.policies.values()]

    app.mount("/web", StaticFiles(directory=ROOT / "web"))
    app.mount("/", console.grc)  # last: everything under /api/v1 is answered by the GRC project itself
    return app
