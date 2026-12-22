"""Step 2.8 - SOAR: decide and run containment safely (SRS M07-01, M07-02, M07-03).

For every requested action, in this order:
  1. guardrails  : protected infrastructure, out-of-lab targets and unsafe names are refused and logged.
  2. approval    : isolating a host or disabling an account on a tier-1/2 (or unknown) asset, or a
                   privileged account, waits for a human. So does anything over the rate cap.
  3. execution   : temporary IP blocks, and low-impact actions on tier-3/4 assets, run by themselves.
Only confirmed (high confidence) incidents create actions. Every step is kept in the action's history.
Blocks and isolation expire after ttl_minutes; everything can be rolled back.
"""
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pipeline.triage import ASSETS, BY_ID, ROOT

POLICY = ROOT / "knowledge" / "soar_policy.json"
EXPIRING = ("block_ip", "isolate_host")  # a disabled account is re-enabled only by a human
# Not asked again for the same target. "failed", "expired" and "rolled_back" may be tried again.
SETTLED = ("active", "pending_approval", "dry_run", "manual", "refused", "rejected")
_ACCOUNT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._$-]{0,63}")


def load_policy(path=POLICY):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _text(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class Soar:
    def __init__(self, drivers, policy=None, assets=ASSETS, actions=None, dry_run=False, now=_utcnow):
        self.drivers, self.policy, self.dry_run, self.now = drivers, policy or load_policy(), dry_run, now
        if not isinstance(assets, list):  # a file; a list is what GRC returned (API-01)
            assets = json.loads(Path(assets).read_text(encoding="utf-8"))
        self.assets = {a["asset_id"]: a for a in assets}
        self.actions = actions or []

    # ---------- planning ----------
    def respond(self, incidents):
        """Turn confirmed incidents into actions: one per playbook stage and target."""
        for incident in incidents:
            for stage in incident["stages"]:
                playbook = BY_ID[stage["technique"]]
                intent = playbook["containment"]
                if intent == "block_ip":
                    kind, targets = "ip", stage["src_ips"]
                elif intent == "disable_account":
                    kind, targets = "account", stage["users"]
                elif playbook.get("isolate") == "source":
                    kind, targets = "ip", stage["src_ips"]
                else:
                    kind, targets = "asset", [incident["target_asset"]]
                context = {"incident_id": incident["incident_id"], "asset": incident["target_asset"],
                           "technique": stage["technique"], "why": stage["why"], "evidence": stage["evidence"][:5],
                           "alert_time": incident["first_seen_utc"]}
                for target in targets or [None]:
                    self.request(intent, target, kind, context)
        return self.actions

    def request(self, intent, target, kind, context=None):
        """One action through guardrails -> approval -> execution."""
        context = context or {}
        incident = context.get("incident_id")
        for old in self.actions:
            if (old["intent"], old["target"]) == (intent, target) and old["status"] in SETTLED:
                if incident and incident not in old["incidents"]:
                    old["incidents"].append(incident)  # one action can contain two incidents
                return old  # already done or already waiting
        action = {"id": f"A{len(self.actions) + 1}", "intent": intent, "target": target, "kind": kind,
                  "status": None, "reason": "", "operations": [], "history": [],
                  "incidents": [incident] if incident else [], **context}
        self.actions.append(action)
        if target is None:
            self._set(action, "manual", "no address or account in the evidence; follow the playbook steps by hand")
            return action
        refusal = self.refusal(action)
        if refusal:
            self._set(action, "refused", refusal)
            return action
        waiting = self.needs_approval(action)
        if waiting:
            self._set(action, "pending_approval", waiting)
        else:
            self._execute(action, "auto")
        return action

    # ---------- safety rules ----------
    def refusal(self, action):
        """Why this action must never run, or None (M07-03)."""
        p, target, kind = self.policy, action["target"], action["kind"]
        if kind == "ip":
            try:
                address = ipaddress.ip_address(target)
            except ValueError:
                return "not a valid IP address"
            if str(address) in p["protected_ips"]:
                return f"protected infrastructure: {p['protected_ips'][str(address)]}"
            if address not in ipaddress.ip_network(p["lab_network"]):
                return "outside the lab network"
        elif kind == "account":
            if not _ACCOUNT.fullmatch(target):
                return "unsafe account name"
            if target.lower() in p["protected_accounts"]:
                return "protected account"
            if action.get("asset") not in p["platforms"]:
                return "no account driver for this host"
        else:
            if target in p["protected_assets"]:
                return "protected infrastructure"
            if target not in p["platforms"]:
                return "no host driver for this asset"
        return None

    def _tier(self, action):
        """GRC criticality of whatever the action would disrupt."""
        if action["kind"] == "ip":
            asset = next((a for a in self.assets.values() if a["ip_or_url"] == action["target"]), None)
        else:
            asset = self.assets.get(action["target"] if action["kind"] == "asset" else action.get("asset"))
        return asset["criticality_tier"] if asset else None

    def needs_approval(self, action):
        """Why a human must decide, or None (M07-02)."""
        p = self.policy
        if action["intent"] != "block_ip":
            tier = self._tier(action)
            if tier not in p["auto_tiers"]:
                return f"asset tier {tier or 'unknown'} needs a human"
            if action["kind"] == "account" and action["target"].lower().startswith(tuple(p["privileged_prefixes"])):
                return "privileged account"
        since = self.now() - timedelta(minutes=p["rate_window_minutes"])
        recent = [a for a in self.actions if a.get("approved_by") == "auto" and _parse(a["executed_at"]) > since]
        if len(recent) >= p["max_auto_actions"]:
            return f"rate cap: {p['max_auto_actions']} automatic actions in {p['rate_window_minutes']} minutes"
        return None

    # ---------- execution, approval, undo ----------
    def _set(self, action, status, note="", by="soar"):
        action["status"], action["reason"] = status, note
        action["history"].append({"at": _text(self.now()), "status": status, "by": by, "note": note})

    def _drivers_for(self, action):
        if action["kind"] == "ip":  # block_ip, or isolating a source address: done on the firewalls
            return self.drivers["firewalls"]
        platform = self.policy["platforms"][action["asset"] if action["kind"] == "account" else action["target"]]
        return [self.drivers["hosts"][platform]]

    def _commands(self, action, undo):
        ttl = self.policy["ttl_minutes"] * 60
        for driver in self._drivers_for(action):
            if action["kind"] == "ip":
                commands = driver.unblock_ip(action["target"]) if undo else driver.block_ip(action["target"], ttl)
            elif action["kind"] == "account":
                method = driver.enable_account if undo else driver.disable_account
                commands = method(action["target"])
            else:
                method = driver.restore_host if undo else driver.isolate_host
                commands = method(self.policy["management_ip"])
            for command in commands:
                yield driver, command

    def _run(self, action, undo=False):
        """Run the commands on every driver. Returns an error text, or None."""
        errors = []
        for driver, command in self._commands(action, undo):
            entry = {"driver": driver.name, "command": command, "undo": undo, "sent": False}
            if not self.dry_run:
                try:
                    entry["sent"] = driver.run(command)
                except OSError as error:
                    entry["error"] = str(error)
                    errors.append(f"{driver.name}: {error}")
            action["operations"].append(entry)
        return "; ".join(errors) or None

    def _execute(self, action, approver):
        error = self._run(action)
        action["approved_by"], action["executed_at"] = approver, _text(self.now())
        if action["intent"] in EXPIRING:
            action["expires_at"] = _text(self.now() + timedelta(minutes=self.policy["ttl_minutes"]))
        if error:  # never report "contained" when a device did not accept the command
            self._set(action, "failed", error, approver)
        else:
            self._set(action, "dry_run" if self.dry_run else "active", "", approver)

    def _find(self, action_id, *statuses):
        for action in self.actions:
            if action["id"] == action_id:
                if action["status"] not in statuses:
                    raise ValueError(f"{action_id} is {action['status']}, not {' or '.join(statuses)}")
                return action
        raise ValueError(f"no action {action_id}")

    def approve(self, action_id, by):
        action = self._find(action_id, "pending_approval")
        refusal = self.refusal(action)  # a human cannot approve past the guardrails either
        if refusal:
            self._set(action, "refused", refusal, by)
        else:
            self._execute(action, by)
        return action

    def reject(self, action_id, by):
        action = self._find(action_id, "pending_approval")
        self._set(action, "rejected", "analyst rejected it", by)
        return action

    def rollback(self, action_id, by, status="rolled_back"):
        action = self._find(action_id, "active", "failed")
        error = self._run(action, undo=True)
        self._set(action, "failed" if error else status, error or "", by)
        return action

    def expire(self):
        """Undo temporary actions whose time is over."""
        due = [a["id"] for a in self.actions
               if a["status"] == "active" and "expires_at" in a and _parse(a["expires_at"]) <= self.now()]
        return [self.rollback(i, "ttl", status="expired") for i in due]
