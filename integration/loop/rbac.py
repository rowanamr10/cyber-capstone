"""Central sign-in, roles and a tamper-evident log for the whole platform (SRS E04-01).

It is a simulation, not a real identity provider: there is no password here. A sign-in gives a signed token that
carries the person and the role; the signature (HMAC over the token with the platform secret) means a token cannot
be made up or its role changed. Every portal checks the same token and the same table of who may do what.

The log is append-only AND hash-chained: each line carries the hash of the line before it, so if any earlier line
is changed, removed or re-ordered, verify() finds it. This is what "tamper-evident" means for the oral defence.
"""
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone

# the four portals / roles the handout names, and two that the GRC register already has: the owner of a risk and the
# compliance officer. The table says what each one may do across the whole platform
ROLES = ("operator", "analyst", "ciso", "auditor", "owner", "officer")
MAY = {
    "read": ROLES,                                   # everyone may look
    "attack": ("operator",),                         # run the Red exercise and send findings
    "contain": ("analyst",),                         # raise incidents and run SOAR containment
    "approve_patch": ("analyst", "ciso"),            # switch a virtual patch on
    "sign": ("ciso", "owner"),                       # sign a decision. GRC still refuses an owner when the risk is high
    "export_audit": ("auditor", "ciso"),             # read the whole tamper-evident log
    "exercise": ("operator", "ciso"),                # start a closed loop, an evasion round or an assurance run
    "lab": ("operator", "analyst"),                  # start and stop the Docker targets
    "edit_risk": ("owner", "ciso"),                  # add a risk or assess it again
    "decide": ("owner", "ciso", "officer", "analyst"),  # ask for a decision
    "report_breach": ("analyst", "officer", "ciso"),
    "send_notice": ("officer", "ciso"),
    "edit_plan": ("owner", "ciso"),                  # change a recovery plan
    "review_contract": ("owner", "officer", "ciso"),
    "review_law": ("officer", "ciso"),               # add a regulation, confirm or reject a mapping
}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Denied(PermissionError):
    """The role is not allowed to do this action."""


class SSO:
    """One sign-in point for all three portals. The secret stands for the identity provider's signing key."""

    def __init__(self, secret=None):
        self.secret = (secret or secrets.token_hex(16)).encode()

    def sign_in(self, person, role):
        if role not in ROLES:
            raise ValueError(f"unknown role {role}")
        body = {"person": person, "role": role, "issued": _now(), "nonce": secrets.token_hex(8)}
        raw = json.dumps(body, sort_keys=True)
        return {"token": raw, "signature": hmac.new(self.secret, raw.encode(), hashlib.sha256).hexdigest()}

    def role_of(self, ticket):
        """The role in a token, but only if the signature is ours. Raises Denied on a forged or changed token."""
        raw, signature = ticket.get("token", ""), ticket.get("signature", "")
        want = hmac.new(self.secret, raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, signature):
            raise Denied("the token is not signed by the identity provider")
        return json.loads(raw)["role"]


class Guard:
    """Checks a token against the action table and writes the result to the tamper-evident log, allow or deny."""

    def __init__(self, sso, ledger):
        self.sso, self.ledger = sso, ledger

    def check(self, ticket, action, what=""):
        person = json.loads(ticket["token"])["person"]
        try:
            role = self.sso.role_of(ticket)
            allowed = role in MAY.get(action, ())
        except Denied:
            role, allowed = "unverified", False
        self.ledger.add(person, role, action, "allow" if allowed else "deny", what)
        if not allowed:
            raise Denied(f"{person} ({role}) may not {action}")
        return role


class Ledger:
    """Append-only, hash-chained log. Each line links to the one before it, so any later change is detected."""

    GENESIS = "0" * 64

    def __init__(self, path):
        self.path = path

    def _last_hash(self):
        rows = self.read()
        return rows[-1]["hash"] if rows else self.GENESIS

    def add(self, person, role, action, result, what=""):
        prev = self._last_hash()
        entry = {"seq": len(self.read()), "utc": _now(), "person": person, "role": role,
                 "action": action, "result": result, "what": what, "prev": prev}
        entry["hash"] = self._hash(entry)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    @staticmethod
    def _hash(entry):
        body = {k: entry[k] for k in entry if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def read(self):
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()]

    def verify(self):
        """Returns (ok, problem). ok is False with the first broken line if the chain was tampered with."""
        prev = self.GENESIS
        for i, entry in enumerate(self.read()):
            if entry.get("prev") != prev:
                return False, f"line {i} points at the wrong previous line"
            if entry.get("hash") != self._hash(entry):
                return False, f"line {i} was changed after it was written"
            prev = entry["hash"]
        return True, "the log is intact"
