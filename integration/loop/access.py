"""Who may do what on the platform (SRS E04-01): the sign-in, the permission table and the log of loop/rbac.py, in front of
every request of the page.

The browser keeps the signed token in a cookie that scripts cannot read. Every request names one action of the table
MAY; a change that is not listed here is refused. It is a demo sign-in: a person of the synthetic company is chosen, there
is no password. Signing a decision still needs the passphrase of the signer.
"""
import base64
import json
import re
import threading

from loop.rbac import MAY, SSO, Denied, Ledger

COOKIE = "session"
ROLE_OF = {"ciso": "ciso", "risk_owner": "owner", "compliance_officer": "officer", "red_operator": "operator",
           "soc_analyst": "analyst", "admin": "auditor"}  # role in the company registry -> role in the table
OPEN = {"/api/people", "/api/session"}  # needed to sign in
CHANGES = [(re.compile(path), action) for path, action in (
    (r"/api/jobs/(loop|round|ops|samples)", "exercise"),
    (r"/api/jobs/lab_red", "attack"),
    (r"/api/jobs/lab_blue", "contain"),
    (r"/api/jobs/lab_(up|down)", "lab"),
    (r"/api/answer", "approve_patch"),
    (r"/api/risks(/[^/]+/assessment)?", "edit_risk"),
    (r"/api/plans", "edit_plan"),
    (r"/api/contracts", "review_contract"),
    (r"/api/signers", "sign"),
    (r"/api/signout", "read"),
    (r"/api/v1/findings", "attack"),
    (r"/api/v1/incidents", "contain"),
    (r"/api/v1/decisions/[^/]+/signature", "sign"),
    (r"/api/v1/decisions", "decide"),
    (r"/api/v1/recovery/check", "read"),
    (r"/api/v1/breaches/[^/]+/sent", "send_notice"),
    (r"/api/v1/breaches", "report_breach"),
    (r"/api/v1/(frameworks|reviews)", "review_law"),
)]


def action_for(method, path):
    """The action of MAY that this request needs. None = not on the list, so it is refused."""
    if method in ("GET", "HEAD"):
        return "export_audit" if path == "/api/audit" else "read"
    return next((action for pattern, action in CHANGES if pattern.fullmatch(path)), None)


class Access:
    def __init__(self, people, folder):
        self.people, self.sso, self.ledger = people, SSO(), Ledger(folder / "audit_chain.jsonl")
        self._lock = threading.Lock()

    def log(self, person, role, action, result, what=""):
        with self._lock:
            self.ledger.add(person, role, action, result, what)

    def sign_in(self, user_id):
        """Returns the cookie."""
        if user_id not in self.people:
            raise ValueError(f"unknown person {user_id}")
        role = ROLE_OF[self.people[user_id]["role"]]
        ticket = self.sso.sign_in(user_id, role)
        self.log(user_id, role, "sign_in", "allow")
        return base64.urlsafe_b64encode(json.dumps(ticket).encode()).decode()

    def who(self, cookie):
        """The person behind a cookie, or None when it is missing, changed, or from before a restart."""
        try:
            ticket = json.loads(base64.urlsafe_b64decode(cookie or ""))
            role = self.sso.role_of(ticket)
            person = json.loads(ticket["token"])["person"]
        except (Denied, ValueError, TypeError, AttributeError, KeyError):
            return None
        return {**self.people[person], "access": role, "may": sorted(a for a, roles in MAY.items() if role in roles)}
