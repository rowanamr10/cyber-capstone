"""The operational layer over one run (SRS E04-01, E05-01, E06-01): who may act, what the AI cost, and the gates.

It wraps a normal run of the platform:
  - a single sign-in (SSO) gives each portal a signed token with its role; the guard checks every privileged
    action against one table and writes allow/deny to a hash-chained, tamper-evident log,
  - the AI calls are metered (tokens, latency, money) against a budget,
  - at the end three quality gates decide whether the release passes.
Nothing here weakens the systems: the guard sits in front of the same actions, and the gates only measure.
"""
import json

from loop import gates
from loop.fake_llm import FakeProvider
from loop.finops import FinOps
from loop.rbac import SSO, Denied, Guard, Ledger
from loop.scenario import Scenario

# which role runs each portal, and the journal systems they stand behind
PORTAL = {"operator": "Red", "analyst": "Blue", "ciso": "GRC", "auditor": "audit"}
SYSTEM_ROLE = {"Red": "operator", "Blue": "analyst", "GRC": "ciso", "Drill": "auditor"}
# the action each journal line counts as, for the tamper-evident record
BASIS_ACTION = {"api": "attack", "tested": "attack", "rule": "contain", "ai": "contain", "person": "approve_patch"}


class Ops:
    def __init__(self, out, grc_url, show=print):
        self.out, self.grc_url, self.show = out, grc_url, show
        self.sso = SSO()
        self.ledger = Ledger(out / "audit_chain.jsonl")
        self.guard = Guard(self.sso, self.ledger)
        self.finops = FinOps()
        self.tickets = {role: self.sso.sign_in(f"{role}@lab.local", role) for role in PORTAL}

    def _policy_demo(self):
        """Show the table is enforced, allow and deny, before the run. Each line is logged."""
        shown = []
        for role, action, ok in [("operator", "attack", True), ("operator", "sign", False),
                                  ("analyst", "contain", True), ("auditor", "contain", False),
                                  ("auditor", "export_audit", True)]:
            try:
                self.guard.check(self.tickets[role], action, "policy check")
                got = True
            except Denied:
                got = False
            assert got == ok, (role, action)
            shown.append((role, action, "allowed" if got else "denied"))
            self.show(f"  {role:<9} {action:<14} {'allowed' if got else 'denied'}")
        return shown

    def _ask_llm(self):
        """A local stand-in provider so briefs are AI-written and metered, with no key and no internet."""
        import anthropic
        from pipeline.llm import claude_summarize
        self.provider = FakeProvider()
        client = anthropic.Anthropic(api_key="not-a-key", base_url=self.provider.url, timeout=5, max_retries=0)

        def ask(incident, events, playbooks):
            prompt = json.dumps({"incident": incident["incident_id"], "events": len(events)})
            return self.finops.meter("blue_brief", lambda: claude_summarize(incident, events, playbooks, client=client), prompt=prompt)
        return ask

    def run(self):
        self.show("\n1. Sign-in and the permission table (E04)")
        for role, ticket in self.tickets.items():
            self.ledger.add(f"{role}@lab.local", role, "sign_in", "allow", "SSO")
        try:
            self.sso.role_of({"token": '{"role": "ciso"}', "signature": "deadbeef"})
            forged_caught = False
        except Denied:
            forged_caught = True
        self.show(f"  a forged token is caught: {'yes' if forged_caught else 'NO'}")
        policy = self._policy_demo()

        self.show("\n2. The run, with the actions checked and logged (E04), and the AI metered (E05)")
        ask = self._ask_llm()
        try:
            result = Scenario(self.out, self.grc_url, lambda q: "ciso@lab.local", show=lambda t: None, ask_llm=ask).run()
        finally:
            self.provider.close()
        # fold the run's journal into the tamper-evident log, each line under the role of its portal
        for row in self._journal():
            role = SYSTEM_ROLE.get(row["system"], "auditor")
            self.ledger.add(f"{role}@lab.local", role, BASIS_ACTION.get(row["basis"], "read"), "allow", row["what"][:80])
        self.show(f"  {len(self.ledger.read())} lines in the tamper-evident log")

        self.show("\n3. The log cannot be changed without it showing (E04)")
        ok, _ = self.ledger.verify()
        tampered, problem = self._tamper_check()
        self.show(f"  intact: {ok}; after editing one line: {'still says intact' if tampered else 'broken -> ' + problem}")

        self.show("\n4. What the AI cost (E05)")
        for r in self.finops.report():
            self.show(f"  {r['module']:<12} {r['calls']} calls  {r['tokens']} tokens  {r['avg_latency_ms']} ms  "
                      f"${r['cost_usd']}  budget {r['budget_tokens']}  {'OVER' if r['over_budget'] else 'ok'}")

        self.show("\n5. Quality gates (E06)")
        briefs = [i.get("brief", {}) for i in result["blue_incidents"]]
        # XAI completeness is about the alerts the SOC must act on (the detections), not GRC's re-test bookkeeping
        alerts = result["incidents"][:len(result["blue_incidents"])]
        rows, released = gates.evaluate(result["findings"], alerts, briefs)
        for r in rows:
            self.show(f"  {r['gate']:<18} {r['value']} (n={r['n']}, need {r['threshold']})  {'PASS' if r['pass'] else 'FAIL'}")
        self.show(f"  release: {'approved' if released else 'blocked'}")

        self._save(result, policy, rows, released)
        return {"ledger_ok": ok, "tamper_caught": not tampered, "finops": self.finops.report(),
                "total_cost": self.finops.total_cost(), "over_budget": self.finops.over_budget(),
                "gates": rows, "released": released, "policy": policy, "run_id": result["run_id"]}

    def _journal(self):
        return [json.loads(line) for line in (self.out / "journal.jsonl").read_text(encoding="utf-8").splitlines()]

    def _tamper_check(self):
        """Copy the log, change one line, and confirm verify() catches it. Returns (fooled?, problem)."""
        copy = self.out / "audit_tampered.jsonl"
        rows = self.ledger.read()
        rows[len(rows) // 2]["what"] = "quietly changed"
        copy.write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n", encoding="utf-8")
        ok, problem = Ledger(copy).verify()
        return ok, problem  # ok True would mean the tampering was NOT caught

    def _save(self, result, policy, gate_rows, released):
        (self.out / "ops.json").write_text(json.dumps(
            {"run_id": result["run_id"], "policy": policy, "finops": self.finops.report(),
             "total_cost_usd": self.finops.total_cost(), "gates": gate_rows, "released": released,
             "ledger_lines": len(self.ledger.read())}, indent=1), encoding="utf-8")
