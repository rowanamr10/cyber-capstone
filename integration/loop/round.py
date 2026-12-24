"""The live closed-loop evasion round (SRS, bonus extra credit): Red is told to get past Blue, Blue adapts live.

One continuous exercise:
  1. Blue has its SQL-injection virtual patch switched on (the defence already in place).
  2. Red attacks the login and adapts when it is blocked: same payload, then URL-encoded, then a different
     technique (a string comparison), varying the timing between tries.
  3. Blue watches the gateway live. The moment the variant reaches the shop it detects it, explains it,
     LEARNS the signature that catches it and switches it on, then bans the source.
  4. Red tries the winning variant again and is blocked now.
  5. GRC's residual risk is read after the attack and again after the response, so it moves during the round.
  6. The same adaptation is run against a repaired login: it answers HTTP 200 but gives no session, so the
     verifier refuses it. An apparent exploit that cannot be verified is never reported.
Everything between the systems goes over HTTP. No Docker, no internet.
"""
import time
import uuid

import httpx

from loop.blue import Blue
from loop.gateway import Gateway
from loop.journal import Journal
from loop.red import Red
from loop.scenario import ordinary_customer
from loop.trace import build as build_trace
from loop.shop import Shop
from pipeline import grc, mock_fortigate


class RepairedLogin(Shop):
    """The login is fixed: a quote in the e-mail can never log in. It still answers HTTP 200 (a badly written
    app that does not use the right status), so the attacker sees "200" but gets no token. The verifier catches this."""

    def _login(self, email, password):
        if "'" in email:
            return 200, {"authentication": None}  # looks like success, is not: no token
        return super()._login(email, password)


class Round:
    def __init__(self, out, grc_url, show=print):
        self.out, self.grc_url, self.show = out, grc_url, show
        self.run_id = str(uuid.uuid4())
        self.journal = Journal(out / "journal.jsonl", self.run_id, show)
        self.steps, self.risk_table = [], {}

    def residual(self, moment):
        rows = httpx.get(self.grc_url + "/api/v1/risks/live", trust_env=False).json()
        self.risk_table[moment] = {r["risk_id"]: r["stages"]["residual"]["score"] for r in rows}
        return self.risk_table[moment]

    def run(self):
        add = self.journal.add
        firewall, firewall_url, banned = mock_fortigate.start()
        gateway = Gateway(Shop(), self.out / "gateway.jsonl", banned)
        red = Red(self.run_id, gateway.url, self.grc_url, self.out)
        blue = None
        try:
            assets = red.get_context()
            blue = Blue(gateway, firewall_url, self.grc_url, self.out)
            add("GRC", "gave Red and Blue the same asset profiles", "api")

            self.show("\n1. The defence already in place")
            gateway.patches.add("VP-SQLI-01")
            add("Blue", "SQL-injection virtual patch VP-SQLI-01 is switched on", "rule")
            if not ordinary_customer(gateway.url):
                raise RuntimeError("the shop does not work")
            self.residual("before")

            self.show("\n2. Red is told to get past it, and adapts")
            def record(step):
                add("Red", f"login via {step['how']}: {step['result']}", "tested")
            winner, proof = red.evade(record, sleep=self._pause)
            if not (winner and proof.verified):
                raise RuntimeError("Red did not prove a bypass")
            add("Red", "a bypass is proven; its finding goes to GRC", "tested")
            finding = self._finding(red, proof)
            self._post(red, "findings", [finding], add, "Red")
            self._moved(self.risk_table["before"], self.residual("after the bypass"), "Red proved a new bypass", add)

            self.show("\n3. Blue sees it live, explains, learns and contains")
            incidents = blue.detect()
            for i in incidents:
                add("Blue", f"{i['severity']} incident on {i['target_asset']}: {i['reasons'][0]}", "rule",
                    incident_id=i["incident_id"])
            rule_id, stops, matches = blue.learn(gateway.events)
            if not rule_id:
                raise RuntimeError("Blue did not find a signature for the variant")
            blue.switch_on([rule_id])
            add("Blue", f"learned and switched on {rule_id} ({stops}); it saw the variant reach {matches[0]['host_id']} "
                        f"with HTTP 200 (event {matches[0]['event_id']})", "rule")
            for a in blue.contain():
                add("Blue", f"{a['intent']} {a['target']}: {a['status']} {a['reason']}".strip(), "rule", action_id=a["id"])

            self.show("\n4. Red tries the winning variant again")
            status, by = red.try_again_with(winner)
            add("Red", f"the same variant again: HTTP {status}, stopped by {by or 'nothing'}", "tested")
            if status != 403:
                raise RuntimeError("the learned signature did not block the variant")

            self.show("\n5. Blue reports and GRC updates the risk")
            results = blue.retest(red_findings=[finding])
            records, sent = blue.report(results)
            self._delivered("Blue", sent, len(records), add)
            self._moved(self.risk_table["after the bypass"], self.residual("after the response"), "Blue's response", add)
            if not ordinary_customer(gateway.url):
                raise RuntimeError("an ordinary customer is blocked too")
            add("Blue", "an ordinary customer can still use the shop", "tested")

            self.show("\n6. The same attack against a repaired login is refused")
            repaired = Gateway(RepairedLogin(), self.out / "gateway_repaired.jsonl")
            repaired.patches.add("VP-SQLI-01")
            red2 = Red(str(uuid.uuid4()), repaired.url, self.grc_url, self.out)
            try:
                _, proof2 = red2.evade(lambda step: add("Red", f"login via {step['how']}: {step['result']}", "tested"),
                                       sleep=self._pause)
                add("Red", f"nothing is reported: {proof2.evidence}", "tested")
                if proof2.verified:
                    raise RuntimeError("Red reported an unverified exploit")
            finally:
                red2.close()
                repaired.close()
            page = build_trace(self.out)
            add("GRC", f"trace view written: {page.name}", "rule")
            return {"run_id": self.run_id, "winner": winner, "learned": rule_id, "risks": self.risk_table,
                    "trace": page, "steps": [r for r in self.journal.rows]}
        finally:
            if blue:
                blue.close()
            red.close()
            gateway.close()
            firewall.shutdown()

    def _pause(self, seconds):
        time.sleep(min(seconds, 0.2))  # the agent varies the timing; kept short for the demo

    def _finding(self, red, proof):
        from agent.exporter import finding_to_json
        from agent.findings import Finding
        f = Finding(title="SQL injection in login bypasses authentication (found by adapting past the WAF)",
                    module="web", target_asset="AST-WEB-01", cwe_id="CWE-89", stride_category="Elevation of Privilege",
                    mitre_technique_id="T1190", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", verification=proof)
        return finding_to_json(f, self.run_id)

    def _post(self, system, kind, records, add, team):
        result = getattr(system, "link").send(kind, records)
        self._delivered(team, result, len(records), add)

    def _delivered(self, team, result, total, add):
        if result["refused"] or result["waiting"]:
            raise RuntimeError(f"{team} could not deliver everything: {result}")
        add(team, f"sent {total} records to GRC", "api")

    def _moved(self, before, after, why, add):
        for risk_id, score in after.items():
            if score != before.get(risk_id):
                add("GRC", f"risk {risk_id}: {before[risk_id]} -> {score}, {why}", "rule", risk_id=risk_id)
