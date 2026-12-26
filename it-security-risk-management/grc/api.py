"""The GRC web API. 3.1: API-01 (SRS M01-02). 3.2: frameworks and search (M08-01). 3.3: upload (M08-02).
3.4: mappings, conflicts and human decisions (M09-01, M09-02, E03-01).
3.5: gaps, drift and traceability (M09-03, M09-04).
3.6: policy documents and AI model register (M08-03, M08-04).
3.7: risk methods, single points of failure and STRIDE (M10-01, M10-02).
3.8: API-03 findings and API-04 incidents, live risk (M01-04, M01-05, M10-03, M10-04).
3.9: treatment, budget and signed decisions (M11).
3.10: recovery plans and sites, supplier contracts, breach clock, after-action reviews (M12).
3.11: the dashboard, one workspace per role, and the action log (M01-06)."""
import json
from contextlib import contextmanager
from typing import Literal

from fastapi import Body, FastAPI, File, Form, HTTPException, Path, Query, Response, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, SecretStr, StrictInt

from grc.conflicts import find_conflicts
from grc.continuity import check_plan
from grc.dashboard import ROLES, Dashboard
from grc.ingest import MAX_BYTES, ingest, save_upload
from grc.knowledge import UPLOADS, load_frameworks, prepare
from grc.live import Rejected
from grc.mapping import Mapper
from grc.registry import ROOT, Registry
from grc.reviews import REVIEWS, Reviews
from grc.search import build_index
from grc.signoff import FOLDER
from grc.sla import audit_sla
from grc.workspace import build


@contextmanager
def refusals():
    try:
        yield
    except PermissionError as error:
        raise HTTPException(403, str(error)) from error
    except ValueError as error:
        raise HTTPException(422, str(error)) from error


class Decision(BaseModel):
    a: str
    b: str
    decision: str
    by: str
    note: str


class Request(BaseModel):
    kind: Literal["treat", "accept", "exception", "policy", "review"]
    target: str
    by: str
    reason: str
    strategy: str = ""
    asset: str = ""
    until: str = ""


class Plan(BaseModel):
    asset_id: str
    rto: StrictInt
    wrt: StrictInt
    data_copy: StrictInt


class Breach(BaseModel):
    asset_id: str
    what: str
    by: str
    aware_utc: str | None = None
    people_affected: int | None = None
    high_risk: bool = True


class Sent(BaseModel):
    clause: str
    by: str
    at_utc: str | None = None


class Signature(BaseModel):
    by: str
    passphrase: SecretStr
    approve: bool
    rationale: str


def create_app(registry=None, frameworks=None, index=None, uploads=UPLOADS, reviews_file=REVIEWS, live_file=None,
               decisions_folder=FOLDER):
    """live_file: keep the received evidence there and start from it. None: start from the samples, keep nothing."""
    registry = registry or Registry()
    frameworks = frameworks or load_frameworks()
    index = index or build_index(frameworks)
    mapper = Mapper(frameworks, index)
    reviews = Reviews(mapper, reviews_file)
    w = build(mapper, registry, live_file=live_file, folder=decisions_folder)
    compliance, writer, register, live = w.compliance, w.writer, w.register, w.live
    treatment, decisions, threats = w.treatment, w.decisions, w.threats
    dashboard = Dashboard(w)
    app = FastAPI(title="GRC platform (CNC 419)", version="1.0")
    app.state.parts = w  # the combined platform (integration/) reads and edits the same register

    @app.middleware("http")
    async def log_and_protect(request, call_next):
        """Logs every action (never the content), and lets the page load only our own files."""
        changes = request.method not in ("GET", "HEAD", "OPTIONS")
        person = request.headers.get("x-person")  # the dashboard sends it
        if changes and request.headers.get("content-type", "").startswith("application/json"):
            try:
                message = json.loads(await request.body())
                person = (message.get("by") if isinstance(message, dict) else None) or person
            except ValueError:
                pass  # the route itself refuses it
        response = await call_next(request)
        if changes:
            source = ROLES.get(request.headers.get("x-workspace"), "API")
            w.audit.record(source, str(person)[:60] if person else None, f"{request.method} {request.url.path}"[:200], response.status_code)
        if not request.url.path.startswith(("/docs", "/redoc")):  # the API documentation loads its script from a CDN
            response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-cache"  # a newer page or risk is seen at once
        return response

    @app.get("/api/v1/assets/profile", summary="API-01: asset criticality for the Red and Blue Teams")
    def assets_profile():
        # Only the contract fields. Owners, values and dependencies stay inside GRC.
        return registry.profiles

    @app.get("/api/v1/frameworks", summary="The loaded frameworks")
    def list_frameworks():
        return [{**{k: v for k, v in f.items() if k != "requirements"}, "requirement_count": len(f["requirements"])}
                for f in frameworks.values()]

    @app.get("/api/v1/requirements/search", summary="Find requirements by words and by meaning")
    def search(q: str = Query(min_length=2), framework: str | None = None, top: int = Query(5, ge=1, le=50)):
        if framework and framework not in frameworks:
            raise HTTPException(404, f"unknown framework {framework}")
        return index.search(q, framework, top)

    @app.post("/api/v1/frameworks", status_code=201, summary="Upload a new regulation (PDF)")
    def upload(file: UploadFile = File(), framework_id: str = Form(), name: str = Form(min_length=2)):
        if framework_id in frameworks:
            raise HTTPException(409, f"{framework_id} is already loaded")
        try:
            framework = ingest(file.file.read(MAX_BYTES + 1), framework_id, name, file_name=file.filename or "upload.pdf")
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        save_upload(framework, uploads)
        frameworks[framework_id] = prepare(framework)
        index.add(framework)  # searchable immediately
        return {k: framework[k] for k in ("framework_id", "name", "source_sha256", "note", "clause_count")} | {
            "requirement_count": len(framework["requirements"])}

    @app.get("/api/v1/mappings", summary="Every clause of one framework with its counterparts in another")
    def mappings(source: str, target: str):
        for name in (source, target):
            if name not in frameworks:
                raise HTTPException(404, f"unknown framework {name}")
        if source == target:
            raise HTTPException(422, "choose two different frameworks")
        rows = mapper.map(source, target)
        for row in rows:
            reviews.apply(row["matches"])
        return {"rows": rows, "not_mapped_unclear_who_must_act": mapper.unclear(source)}

    @app.get("/api/v1/conflicts", summary="Obligations that cannot always be met together, for legal review")
    def conflicts():
        return reviews.apply(find_conflicts(mapper))

    @app.post("/api/v1/reviews", status_code=201, summary="A person confirms or rejects a mapping or a conflict")
    def review(d: Decision):
        try:
            return reviews.decide(d.a, d.b, d.decision, d.by, d.note)
        except KeyError as error:
            raise HTTPException(404, error.args[0]) from error
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.get("/api/v1/compliance/gaps", summary="Status of every clause of one framework, and what is missing")
    def gaps(framework: str):
        if framework not in frameworks:
            raise HTTPException(404, f"unknown framework {framework}")
        return compliance.gaps(framework)

    @app.get("/api/v1/compliance/drift", summary="Controls that a Red Team attack got past, and the clauses affected")
    def drift():
        return compliance.drift()

    @app.get("/api/v1/trace", summary="Clause -> control -> policy -> evidence -> risk")
    def trace(clause: str):
        try:
            return compliance.trace(clause)
        except KeyError as error:
            raise HTTPException(404, error.args[0]) from error

    @app.get("/api/v1/policies/{policy_id}/{tier}", summary="One generated document: tier 1 policy, 2 standard, 3 procedure")
    def policy(policy_id: str, tier: int = Path(ge=1, le=3)):
        if policy_id not in compliance.policies:
            raise HTTPException(404, f"unknown policy {policy_id}")
        approval = decisions.policy_approvals().get(policy_id)
        return {"document_id": writer.ids(policy_id)[tier], "tier": tier, "status": "approved" if approval else "draft",
                "markdown": writer.write(policy_id, tier, approval)}

    @app.get("/api/v1/ai-models", summary="The AI models in use and the result of every governance check")
    def ai_models():
        return compliance.models.report()

    @app.get("/api/v1/risks", summary="The risk register, scored with the chosen method")
    def risks(method: str = "NIST"):
        if method not in register.methods:
            raise HTTPException(404, f"unknown method, use one of: {', '.join(register.methods)}")
        return register.assess(method)

    @app.post("/api/v1/findings", status_code=201, summary="API-03: verified Red Team findings (JSON or SARIF 2.1.0)")
    def findings(response: Response, message: dict = Body()):
        try:
            results = live.receive_findings(message)
        except Rejected as error:
            raise HTTPException(422, str(error)) from error
        if all(r["status"] == "already known" for r in results):
            response.status_code = 200
        return {"results": results} if "runs" in message else results[0]

    @app.post("/api/v1/incidents", status_code=201, summary="API-04: Blue Team incidents and containment")
    def incidents(response: Response, record: dict = Body()):
        try:
            result = live.receive_incident(record)
        except Rejected as error:
            raise HTTPException(422, str(error)) from error
        if result["status"] != "new":
            response.status_code = 200  # the same incident again, or its newer status
        return result

    @app.get("/api/v1/risks/live", summary="Planned, inherent and residual risk with the evidence behind them")
    def live_risks(method: str = "NIST"):
        if method not in register.methods:
            raise HTTPException(404, f"unknown method, use one of: {', '.join(register.methods)}")
        return list(live.scores(method).values())

    @app.get("/api/v1/risks/history", summary="Every message that arrived, with the risk before and after")
    def risk_history():
        return live.history

    @app.get("/api/v1/treatments/{risk_id}", summary="Mitigate, transfer, avoid and accept for one risk")
    def treatments(risk_id: str):
        if risk_id not in treatment.risks:
            raise HTTPException(404, f"unknown risk {risk_id}")
        return treatment.workbench(risk_id)

    @app.get("/api/v1/budget", summary="The best combination of safeguards for a budget")
    def budget(egp: int = Query(ge=0)):
        return treatment.optimize(egp)

    @app.get("/api/v1/decisions", summary="Every decision, its signature and whether it still counts today")
    def list_decisions():
        return decisions.all()

    @app.post("/api/v1/decisions", status_code=201, summary="Ask for a decision. Acceptance, exception and policy wait for the CISO")
    def ask(r: Request):
        with refusals():
            if r.kind == "treat":
                return decisions.treat(r.target, r.strategy, r.by, r.reason)
            if r.kind == "accept":
                return decisions.accept(r.target, r.by, r.reason, r.until)
            if r.kind == "exception":
                return decisions.exception(r.target, r.asset, r.by, r.reason, r.until)
            if r.kind == "review":
                return decisions.review(r.target, r.by, r.reason)
            return decisions.policy(r.target, r.by, r.reason)

    @app.post("/api/v1/decisions/{decision_id}/signature", summary="The CISO or the risk owner approves or rejects, with a passphrase")
    def sign(decision_id: str, x: Signature):
        with refusals():
            return decisions.sign(decision_id, x.by, x.passphrase.get_secret_value(), x.approve, x.rationale)

    @app.get("/api/v1/recovery", summary="Every recovery plan: RTO + WRT <= MTD, and data copy <= RPO on its own")
    def recovery():
        return w.continuity.analysis()

    @app.post("/api/v1/recovery/check", summary="Would this plan be allowed? 422 when RTO + WRT is more than the MTD")
    def check(p: Plan):
        with refusals():
            if p.asset_id not in registry.assets:
                raise ValueError(f"unknown asset {p.asset_id}")
            return check_plan(registry.assets[p.asset_id], p.rto, p.wrt, p.data_copy)

    @app.get("/api/v1/recovery/sites", summary="Cold, warm, hot, mirrored or shared site for every system")
    def sites(budget: int | None = Query(None, ge=0)):
        return w.continuity.recommend_sites(budget)

    @app.post("/api/v1/sla", summary="Upload a supplier contract (PDF or text): vague and missing terms")
    def sla(file: UploadFile = File(), asset_id: str | None = Form(None)):
        with refusals():
            if asset_id and asset_id not in registry.assets:
                raise ValueError(f"unknown asset {asset_id}")
            return audit_sla(file.file.read(MAX_BYTES + 1), registry.assets.get(asset_id))

    @app.get("/api/v1/breaches", summary="Personal data breaches with the time left for every notice")
    def list_breaches():
        return [{**b, "clock": w.breaches.clock(b)} for b in w.breaches.all()]

    @app.post("/api/v1/breaches", status_code=201, summary="A person says that this is a personal data breach: the clock starts")
    def open_breach(b: Breach):
        with refusals():
            row = w.breaches.open(b.asset_id, b.what, b.by, b.aware_utc, b.people_affected, b.high_risk)
            return {**row, "clock": w.breaches.clock(row), "draft": w.breaches.draft(row)}

    @app.post("/api/v1/breaches/{breach_id}/sent", summary="A person sent this notice")
    def sent(breach_id: str, s: Sent):
        with refusals():
            row = w.breaches.mark_sent(breach_id, s.clause, s.by, s.at_utc)
            return {**row, "clock": w.breaches.clock(row)}

    @app.get("/api/v1/incidents/{incident_id}/review", summary="The after-action review of one incident")
    def review_of(incident_id: str):
        with refusals():
            full_id = w.reviews.find(incident_id)["incident_id"]
            approval = decisions.review_approvals().get(full_id)
            return {**w.reviews.review(full_id), "signed": bool(approval), "markdown": w.reviews.markdown(full_id, approval)}

    @app.get("/api/v1/dependencies", summary="Single points of failure and recovery times that contradict each other")
    def dependencies():
        return {"single_points_of_failure": threats.single_points_of_failure(), "slower_than_needed": threats.slower_than_needed()}

    @app.get("/api/v1/threats/{asset_id}", summary="STRIDE threats of one asset with the Red and Blue evidence")
    def stride(asset_id: str):
        if asset_id not in registry.assets:
            raise HTTPException(404, f"unknown asset {asset_id}")
        return threats.stride(asset_id)

    @app.get("/api/v1/workspaces/{role}", summary="Everything one role needs to see: red, soc, ciso or admin")
    def workspace(role: str):
        if role not in ROLES:
            raise HTTPException(404, f"unknown workspace, use one of: {', '.join(ROLES)}")
        return dashboard.view(role)

    app.mount("/", StaticFiles(directory=ROOT / "web", html=True))  # last, so the API routes win
    return app
