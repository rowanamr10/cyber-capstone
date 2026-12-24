"""The failure drill (SRS E08-01, E06-01): break one part after the other during a real exercise, and check what survives.

GRC, the firewall and the LLM provider are really stopped or really do not answer. Nothing is only simulated in a variable.
"""
import json
import uuid

import anthropic
import httpx

from loop.blue import Blue
from loop.fake_llm import FakeProvider
from loop.gateway import Gateway
from loop.journal import Journal
from loop.link import Link, NoContext
from loop.red import Red
from loop.scenario import ordinary_customer, start_grc, stop_grc
from loop.shop import Shop
from pipeline import mock_fortigate
from pipeline.grc import incident_record, now_text
from pipeline.llm import claude_summarize

NOWHERE = "http://127.0.0.1:9"  # nothing listens here


class LosesTheAnswer:
    """The message arrives, but the connection breaks before the answer. The sender cannot know that it arrived."""

    def __init__(self, client):
        self.client, self.broken = client, True

    def post(self, url, json):
        answer = self.client.post(url, json=json)
        if self.broken:
            self.broken = False
            raise httpx.ReadTimeout("the answer was lost")
        return answer


class Drill:
    def __init__(self, out, show=print):
        self.out, self.show, self.results = out, show, []
        self.run_id = str(uuid.uuid4())
        self.journal = Journal(out / "journal.jsonl", self.run_id, show=lambda text: None)

    def check(self, failure, happened, passed):
        self.results.append({"failure": failure, "happened": happened, "passed": bool(passed)})
        self.journal.add("Drill", f"{failure}: {happened}", "tested", passed=bool(passed))
        self.show(f"  {'PASS' if passed else 'FAIL'}  {failure}\n        {happened}")

    def store(self):
        """What GRC knows now, read from its own file."""
        data = json.loads((self.out / "grc" / "live.json").read_text(encoding="utf-8"))
        return len(data["findings"]), len(data["incidents"])

    def scores(self):
        rows = httpx.get(self.grc_url + "/api/v1/risks/live", trust_env=False).json()
        return {r["risk_id"]: r["stages"]["residual"]["score"] for r in rows}

    def run(self):
        folder = self.out / "grc"
        folder.mkdir(exist_ok=True)
        self.grc, self.grc_url = start_grc(folder)
        self.port = int(self.grc_url.rsplit(":", 1)[1])
        firewall, firewall_url, banned = mock_fortigate.start()
        gateway, provider = Gateway(Shop(), self.out / "gateway.jsonl", banned), FakeProvider()
        claude = anthropic.Anthropic(api_key="not-a-key", base_url=provider.url, timeout=0.5, max_retries=0)
        red = Red(self.run_id, gateway.url, self.grc_url, self.out)
        blue = None
        try:
            red.get_context()  # while everything works, so that Red and Blue have a saved copy
            Link("blue", red.client, self.grc_url, self.out).assets()
            stop_grc(self.grc)
            self.show("\nGRC is stopped")
            blue = Blue(gateway, NOWHERE, self.grc_url, self.out, lambda *q: claude_summarize(*q, client=claude))
            self._old_profiles(red, blue)
            findings = self._exercise(red, blue)
            self._firewall_and_llm(red, blue, provider, firewall_url)
            waiting = self._queue(red, blue, findings)
            self.grc, _ = start_grc(folder, self.port)
            self.show("\nGRC is started again")
            records = self._recovery(red, blue, waiting)
            self._repeated_and_late(blue, findings, records)
            self._broken_messages(blue, findings[0], records[0])
            self.check("After all of this", "an ordinary customer can still use the shop", ordinary_customer(gateway.url))
        finally:
            if blue:
                blue.close()
            red.close()
            gateway.close()
            provider.close()
            firewall.shutdown()
            stop_grc(self.grc)
        return self.results

    # ---- GRC is away ----

    def _old_profiles(self, red, blue):
        assets = red.get_context()
        self.check("GRC is down, Red needs the scope", f"Red uses {len(assets)} saved profiles from {red.link.stale_since}",
                   len(assets) == 6 and red.link.stale_since)
        asked = blue.soar.request("isolate_host", "AST-LNX-01", "asset")
        self.check("GRC is down, the asset tiers are old", f"isolating a tier 3 server is not automatic any more: {asked['status']}",
                   asked["status"] == "pending_approval")
        blue.soar.reject(asked["id"], "drill")
        empty = self.out / "new_computer"
        empty.mkdir()
        try:
            Link("red", red.client, self.grc_url, empty).assets()
            self.check("GRC is down and nothing was saved", "Red went on without a scope", False)
        except NoContext:
            self.check("GRC is down and nothing was saved", "Red refuses to start, because it does not know the scope", True)

    def _exercise(self, red, blue):
        findings, _ = red.attack(red.get_context())
        incidents = blue.detect()
        self.check("GRC is down during the attack", f"Red still proves {len(findings)} findings and Blue still raises "
                   f"{len(incidents)} incidents", len(findings) == 5 and len(incidents) == 2)
        return findings

    # ---- the firewall and the LLM ----

    def _firewall_and_llm(self, red, blue, provider, firewall_url):
        failed = blue.contain()[-1]
        status, _ = red.try_again()
        self.check("The firewall does not answer", f"the action is {failed['status']}, not \"contained\", and Red still gets "
                   f"HTTP {status}", failed["status"] == "failed" and status == 200)
        blue.soar.drivers["firewalls"][0].base_url = firewall_url
        done = blue.contain()[-1]
        status, by = red.try_again()
        self.check("The firewall is back", f"the next try is {done['status']}, Red gets HTTP {status} from {by}",
                   done["status"] == "active" and status == 403)

        first = blue.incidents[0]
        self.check("The LLM does not answer in time", f"the incident has a template summary at once, {len(blue.briefs.waiting)} "
                   "questions wait", first["brief"]["generated_by"] == "template" and len(blue.briefs.waiting) == 2)
        provider.mode = "invents"
        briefs = blue.briefs.retry()
        why = briefs[first["incident_id"]].get("llm_rejected", "")
        self.check("The LLM invents evidence", f"refused: {why}", "evt-999999" in why)
        provider.mode = "good"
        by_id = {e["event_id"]: {**e, "raw_log": e["request"]} for e in blue.gateway.events}
        brief = blue.briefs.write(first, by_id)
        self.check("The LLM is back", f"its summary passes the evidence check: {brief['summary']}", brief["generated_by"] == "llm")

    # ---- the queue ----

    def _queue(self, red, blue, findings):
        kept = red.publish(findings)["waiting"]
        blue.switch_on(blue.patches_needed(findings))
        _, sent = blue.report(blue.retest(findings))
        self.check("GRC is down, results must be sent", f"{kept} findings and {sent['waiting']} incidents wait in files on disk",
                   (kept, sent["waiting"]) == (5, 7))
        return kept, sent["waiting"]

    def _recovery(self, red, blue, waiting):
        # Blue first: the re-tests now arrive before the findings they are about
        restarted = Link("blue", blue.client, self.grc_url, self.out)  # as after a restart of Blue: the queue is read from disk
        blue.link = restarted
        late = restarted.deliver()
        first = red.link.deliver()
        self.check("GRC is back, after a restart of Blue", f"{len(first['answers'])} findings and {len(late['answers'])} incidents "
                   f"arrive, GRC has {self.store()}", (len(first["answers"]), len(late["answers"])) == waiting == self.store())
        scores = self.scores()
        self.check("The re-tests arrived before the findings", f"the risks are the same as in the normal run: R-01 {scores['R-01']}, "
                   f"R-02 {scores['R-02']}, R-03 {scores['R-03']}", (scores["R-01"], scores["R-02"], scores["R-03"]) == (54, 39, 28))
        return [incident_record(i, blue.soar.actions) for i in blue.incidents]

    def _repeated_and_late(self, blue, findings, old):
        known, link = self.store(), blue.link
        solved = incident_record(blue.incidents[0], blue.soar.actions, resolved_at=now_text())
        solved["mttr_sec"] = old[0]["mttr_sec"] + 60  # an analyst solved it a minute later
        link.client = LosesTheAnswer(blue.client)
        first = link.send("incidents", [solved])
        again = link.flush()
        self.check("The answer of GRC is lost", f"{first['waiting']} message is sent again, GRC says: {again['answers'][0]['status']}",
                   first["waiting"] == 1 and again["answers"][0]["status"] == "already known")
        before = self.scores()
        answers = link.send("findings", findings)["answers"]
        self.check("Every finding arrives twice", f"GRC says {', '.join(sorted({a['status'] for a in answers}))}, the risks do not move",
                   {a["status"] for a in answers} == {"already known"} and self.scores() == before and self.store() == known)
        late = link.send("incidents", old[:1])["answers"][0]["status"]
        self.check("An old status arrives after the newer one", f"GRC says: {late}. The incident stays mitigated",
                   late == "older than what we know" and self.scores() == before)

    def _broken_messages(self, blue, finding, incident):
        before, known = self.scores(), self.store()
        url = self.grc_url + "/api/v1/"
        cut = httpx.post(url + "findings", content=json.dumps(finding)[:200], headers={"Content-Type": "application/json"},
                         trust_env=False)
        self.check("The JSON is cut in the middle", f"HTTP {cut.status_code}", cut.status_code == 422)
        new = {"finding_id": str(uuid.uuid4())}
        good = finding | new
        bad = {"a field is missing": {k: v for k, v in good.items() if k != "cwe_id"},
               "it is not verified": good | {"exploit_status": "suspected"},
               "the asset is unknown": good | {"target_asset": "AST-XYZ-99"},
               "the time is not UTC": good | {"timestamp_utc": "2026-12-25T01:00:00+02:00"},
               "the time is in the future": good | {"timestamp_utc": "2099-01-01T00:00:00Z"}}
        result = blue.link.send("findings", bad.values())
        for name, refused in zip(bad, result["refused"]):
            self.check(f"A finding is wrong, {name}", refused["why"][:110], refused["why"].startswith("HTTP 422"))
        self.check("After the wrong messages", f"{len(result['refused'])} are put aside with the reason, nothing changed in GRC",
                   len(result["refused"]) == 5 and not result["waiting"] and self.scores() == before and self.store() == known)
        mixed = blue.link.send("incidents", [incident | {"mttd_sec": -1}, incident | {"incident_id": str(uuid.uuid4())}])
        self.check("A wrong message stands before a good one", f"{len(mixed['refused'])} refused, {len(mixed['answers'])} accepted",
                   (len(mixed["refused"]), len(mixed["answers"])) == (1, 1))
