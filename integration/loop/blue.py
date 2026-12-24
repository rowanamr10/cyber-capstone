"""The Blue side: the triage, SOAR, virtual patches and reports of fundamentals-of-cybersecurity/ on the gateway log."""
import json
import uuid

import httpx

from loop.briefs import Briefs
from loop.link import Link
from loop.shop import ACCOUNTS, TEST_PASSWORD
from pipeline import grc, waf
from pipeline.adapters import default_drivers
from pipeline.soar import Soar, load_policy
from pipeline.triage import group_incidents

ADDRESS = "127.0.0.10"  # Blue's scanner. Blue tests the patches from here, because Red's address is blocked
TECHNIQUE = {"VP-SQLI-01": "T1190", "VP-SQLI-02": "T1190", "VP-XSS-01": "T1190", "VP-PROMPT-01": "T1059"}  # same ids that Red uses
STOPS = {r["id"]: r["stops"] for r in waf.RULES}


def web_alerts(events, now=None):
    """One alert per rule, source and asset, with its evidence. Works without the exercise tags (DEP-02)."""
    groups = {}
    for e in events:
        rule = waf.check(e["request"])
        if rule and e["host_id"]:
            groups.setdefault((rule, e["src_ip"], e["host_id"]), []).append(e)
    alerts = []
    for (rule, src_ip, host), hits in groups.items():
        reached = [e for e in hits if e["status"] == 200]
        ids = [e["event_id"] for e in hits]
        alerts.append({
            "rule_id": rule.replace("VP-", "WEB-"), "mitre_technique_id": TECHNIQUE[rule], "source": "rule",
            "first_seen_utc": hits[0]["timestamp_utc"], "timestamp_utc": now or grc.now_text(), "host_id": host,
            "src_ip": src_ip, "user": None, "evidence_event_ids": ids,
            "explanation": f"{len(hits)} request(s) from {src_ip} to {host} match {rule} ({STOPS[rule]}), first {ids[0]}: "
                           f"{waf.normalise(hits[0]['request'])[:90]}. The shop accepted {len(reached)} of them (HTTP 200)."})
    return alerts


class Blue:
    def __init__(self, gateway, firewall_url, grc_url, out, ask_llm=None):
        self.gateway, self.out, self.briefs = gateway, out, Briefs(ask_llm)
        self.client = httpx.Client(trust_env=False, timeout=5)
        self.link = Link("blue", self.client, grc_url, out)
        self.assets = self.link.assets()  # API-01, checked against the contract
        self.tiers = {a["asset_id"]: a["criticality_tier"] for a in self.assets}
        # The same policy as the project. Only the addresses differ, because this lab lives on one computer.
        policy = load_policy() | {"lab_network": "127.0.0.0/8",
                                  "protected_ips": {"127.0.0.1": "this computer", ADDRESS: "Blue scanner"}}
        if self.link.stale_since:  # a system may have become critical since then: a person decides about every host and account
            policy["auto_tiers"] = []
        self.soar = Soar(default_drivers(firewall_url), policy=policy, assets=self.assets)
        self.incidents = []

    def detect(self):
        """Detection first, without the exercise tags. The tags are added after it, to link the records."""
        blind = [{k: v for k, v in e.items() if k not in ("exercise_run_id", "attack_stage")} for e in self.gateway.events]
        self.incidents = group_incidents(web_alerts(blind), self.tiers)
        by_id = {e["event_id"]: {**e, "raw_log": e["request"]} for e in blind}
        run_of = {e["event_id"]: e["exercise_run_id"] for e in self.gateway.events}
        for i in self.incidents:
            # the event numbers start at 1 in every run, so the log they come from is part of the id
            i["incident_id"] = str(uuid.uuid5(self.gateway.log_id, i["incident_id"]))
            i["exercise_run_id"] = run_of[i["evidence_event_ids"][0]]
            i["attack_start_utc"] = next(e["timestamp_utc"] for e in self.gateway.events
                                         if e["exercise_run_id"] == i["exercise_run_id"])
            i["brief"] = self.briefs.write(i, by_id)
        return self.incidents

    def contain(self):
        self.soar.respond(self.incidents)
        self._save("soar_actions.json", self.soar.actions)
        return self.soar.actions

    def learn(self, events):
        """Live adaptation (E02-01): a signature that already catches the variant but is not switched on yet.
        Blue finds it because the attack reached the shop (HTTP 200) while the enabled patches let it through."""
        got_through = [e for e in events if e["status"] == 200 and e["host_id"]]
        for rule in waf.RULES:
            import re
            matches = [e for e in got_through if re.search(rule["pattern"], waf.normalise(e["request"]), re.IGNORECASE)]
            if matches and rule["id"] not in self.gateway.patches:
                return rule["id"], STOPS.get(rule["id"], rule["id"]), matches
        return None, None, []

    def patches_needed(self, findings):
        """The virtual patches that would stop Red's proven attacks."""
        return sorted({r["rule"] for r in waf.retest(findings) if r["rule"]})

    def switch_on(self, patches):
        self.gateway.patches.update(patches)

    def retest(self, findings=None, red_findings=None):
        findings = findings if findings is not None else red_findings
        """M07-04: really send every PoC of Red through the gateway again and see what happens."""
        results = []
        with httpx.Client(base_url=self.gateway.url, transport=httpx.HTTPTransport(local_address=ADDRESS)) as client:
            login = {"email": ACCOUNTS["user_a"], "password": TEST_PASSWORD}
            token = client.post("/rest/user/login", json=login).json()["authentication"]["token"]
            for f in findings:
                rule, step = None, 0
                for step, line in enumerate(f["verified_poc"]["request"].splitlines(), 1):
                    rule = self._send(client, line, token).headers.get("X-Blocked-By")
                    if rule:
                        break
                note = (f"{rule} blocks step {step}" if rule else "a WAF cannot check who owns an object: fix the check in code"
                        if f["cwe_id"] == "CWE-639" else "the virtual patch is not switched on")
                results.append({**{k: f[k] for k in ("finding_id", "exercise_run_id", "target_asset", "cwe_id",
                                                    "mitre_technique_id", "timestamp_utc")},
                                "result": "blocked" if rule else "not_blocked", "rule": rule, "note": note,
                                "detected": any((i["target_asset"], i["exercise_run_id"]) == (f["target_asset"], f["exercise_run_id"])
                                                and f["mitre_technique_id"] in i["techniques"] for i in self.incidents)})
        self._save("virtual_patches.json", results)
        return results

    @staticmethod
    def _send(client, line, token):
        if line.startswith("PROMPT "):
            return client.post("/chat", json={"message": line.removeprefix("PROMPT ")})
        method, path, *body = line.split(" ", 2)
        return client.request(method, path, content=body[0] if body else None, headers={"Authorization": f"Bearer {token}"})

    def report(self, results=()):
        """API-04: the incidents with their times, and the re-test of every finding. Returns the records and what GRC said."""
        records = [grc.incident_record(i, self.soar.actions) for i in self.incidents] + [grc.finding_record(r) for r in results]
        self._save("incidents_api04.json", records)
        return records, self.link.send("incidents", records)

    def close(self):
        self.client.close()

    def _save(self, name, data):
        (self.out / name).write_text(json.dumps(data, indent=1), encoding="utf-8")
