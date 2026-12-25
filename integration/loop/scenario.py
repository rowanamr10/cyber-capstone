"""The closed loop: GRC -> Red -> Blue -> GRC. Everything between the systems goes over HTTP."""
import threading
import time
import uuid

import httpx
import uvicorn

from grc.api import create_app
from loop.blue import Blue
from loop.gateway import Gateway
from loop.journal import Journal
from loop.red import Red
from loop.trace import build as build_trace
from loop.shop import ACCOUNTS, TEST_PASSWORD, Shop
from pipeline import mock_fortigate

CUSTOMER = "127.0.0.20"  # an ordinary customer, to show that nobody else is disturbed


def start_grc(folder, port=0):
    """The real GRC server with its own empty evidence folder. Returns (server, url)."""
    app = create_app(reviews_file=folder / "reviews.json", live_file=folder / "live.json", decisions_folder=folder / "governance")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    server.thread = threading.Thread(target=server.run, daemon=True)
    server.thread.start()
    while not server.started:
        if not server.thread.is_alive():
            raise SystemExit(f"Port {port} is in use. Stop the other server (Ctrl+C there) or choose another with --port.")
        time.sleep(0.05)
    return server, f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"


def stop_grc(server):
    server.should_exit = True
    server.thread.join(15)


def ordinary_customer(url):
    """Three normal requests. Returns True when all of them were answered."""
    with httpx.Client(base_url=url, transport=httpx.HTTPTransport(local_address=CUSTOMER)) as c:
        login = c.post("/rest/user/login", json={"email": ACCOUNTS["user_a"], "password": TEST_PASSWORD})
        token = login.json().get("authentication", {}).get("token", "")
        return all(r.status_code == 200 for r in (
            login, c.get("/rest/basket/3", headers={"Authorization": f"Bearer {token}"}),
            c.post("/chat", json={"message": "What's in my order, or was it 1 = one item?"})))


class Scenario:
    def __init__(self, out, grc_url, ask_person, show=print, ask_llm=None):
        """ask_person(question) -> the name of the person who approves, or "" for no."""
        self.out, self.grc_url, self.ask, self.show, self.ask_llm = out, grc_url, ask_person, show, ask_llm
        self.run_id = str(uuid.uuid4())
        self.journal = Journal(out / "journal.jsonl", self.run_id, show)
        self.risk_table = {}

    def risks(self, moment):
        """The risk scores now (0 to 100). Kept per moment for the summary."""
        rows = httpx.get(self.grc_url + "/api/v1/risks/live", trust_env=False).json()
        self.risk_table[moment] = {r["risk_id"]: r["stages"]["residual"]["score"] for r in rows}
        return self.risk_table[moment]

    def _moved(self, before, after, why):
        for risk_id, score in after.items():
            if score != before[risk_id]:
                self.journal.add("GRC", f"risk {risk_id}: {before[risk_id]} -> {score}, {why}", "rule", risk_id=risk_id)

    def _sent(self, team, result, total):
        if result["refused"] or result["waiting"]:
            raise RuntimeError(f"{team} could not deliver everything: {result}")
        self.journal.add(team, f"sent {total} records to GRC", "api")

    def run(self):
        add = self.journal.add
        firewall, firewall_url, banned = mock_fortigate.start()
        gateway = Gateway(Shop(), self.out / "gateway.jsonl", banned)
        red, blue = Red(self.run_id, gateway.url, self.grc_url, self.out), None
        try:
            self.show("\n1. GRC gives the context")
            assets = red.get_context()
            blue = Blue(gateway, firewall_url, self.grc_url, self.out, self.ask_llm)
            top = ", ".join(a["asset_id"] for a in assets if a["criticality_tier"] == 1)
            add("GRC", f"gave the same {len(assets)} asset profiles to Red and Blue (tier 1: {top})", "api")
            start = self.risks("before")

            self.show("\n2. Red attacks through Blue's gateway")
            if not ordinary_customer(gateway.url):
                raise RuntimeError("the shop does not work")
            findings, _ = red.attack(assets)
            add("Red", "chose the order of the targets", "ai" if red.llm.online else "rule")
            for f in findings:
                steps = f" in {len(f['chain_steps'])} steps" if len(f["chain_steps"]) > 1 else ""
                add("Red", f"proved {f['cwe_id']} on {f['target_asset']}{steps}: {f['chain_steps'][-1]['description']}", "tested",
                    finding_id=f["finding_id"], asset=f["target_asset"])
            self._sent("Red", red.publish(findings), len(findings))
            attacked = self.risks("after the attack")
            self._moved(start, attacked, "a verified attack")

            self.show("\n3. Blue detects, explains and contains")
            for i in blue.detect():
                add("Blue", f"{i['severity']} incident on {i['target_asset']}: {i['reasons'][0]}", "rule",
                    incident_id=i["incident_id"], asset=i["target_asset"], evidence=i["evidence_event_ids"])
                if i["brief"]["generated_by"] == "llm":
                    add("Blue", f"summary: {i['brief']['summary']}", "ai", incident_id=i["incident_id"])
                elif "llm_rejected" in i["brief"]:
                    add("Blue", f"the LLM gave no usable summary ({i['brief']['llm_rejected']}), the template is used", "rule",
                        incident_id=i["incident_id"])
            for a in blue.contain():
                add("Blue", f"{a['intent']} {a['target']}: {a['status']} {a['reason']}".strip(), "rule", action_id=a["id"],
                    incidents=a["incidents"])
            status, by = red.try_again()
            add("Red", f"tried the injection again: HTTP {status}, stopped by {by or 'nothing'}", "tested")

            self.show("\n4. A person decides about the virtual patches")
            patches = blue.patches_needed(findings)
            name = self.ask(f"Switch on {', '.join(patches)} in front of the shop?").strip()
            if name:
                blue.switch_on(patches)
            add("Blue", f"virtual patches {', '.join(patches)}: {'approved' if name else 'NOT approved, they stay off'}", "person",
                by=name or None)

            self.show("\n5. Blue tests every proven attack again and reports to GRC")
            results = blue.retest(findings)
            for r in results:
                add("Blue", f"{r['cwe_id']} on {r['target_asset']}: {r['result'].replace('_', ' ')}, {r['note']}", "tested",
                    finding_id=r["finding_id"])
            if not ordinary_customer(gateway.url):
                raise RuntimeError("an ordinary customer is blocked too")
            add("Blue", "an ordinary customer can still log in, open the basket and chat", "tested")
            records, sent = blue.report(results)
            self._sent("Blue", sent, len(records))

            self.show("\n6. GRC updates the risk and writes the after-action reviews")
            self._moved(attacked, self.risks("after the response"), "Blue's response")
            for i in records[:len(blue.incidents)]:
                review = httpx.get(f"{self.grc_url}/api/v1/incidents/{i['incident_id']}/review", trust_env=False).json()
                (self.out / f"review_{i['target_asset']}.md").write_text(review["markdown"], encoding="utf-8")
                times = ", ".join(f"{t['time']} {t['seconds']} s ({t['result']})" for t in review["times"])
                add("GRC", f"after-action review for {i['target_asset']}: {times}. Draft, a person must sign it", "rule",
                    incident_id=i["incident_id"])
            page = build_trace(self.out)
            add("GRC", f"trace view written: {page.name}", "rule")
            return {"run_id": self.run_id, "findings": findings, "incidents": records, "retest": results,
                    "risks": self.risk_table, "trace": page, "blue_incidents": blue.incidents}
        finally:
            if blue:
                blue.close()
            red.close()
            gateway.close()
            firewall.shutdown()
