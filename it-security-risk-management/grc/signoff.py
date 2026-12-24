"""Step 3.9 - decisions that only a person can make (SRS M11-01, M11-03).

    treat      mitigate, transfer or avoid a risk: decided by the risk owner or the CISO
    accept     live with a risk until a date        }
    exception  a control does not apply for a while } locked in PENDING_CISO_APPROVAL until a person signs
    policy     a generated policy topic of step 3.6 }
    review     an after-action review of step 3.10  }

Who may sign: the CISO. The owner of a risk may also sign an acceptance, but not when the level is high. Nobody signs their
own request. The platform can recommend, it has no key and cannot sign.

A signature is Ed25519 over the whole decision with its reason. The private key is encrypted with the signer's passphrase,
so changing one word later, or signing without the passphrase, is noticed.
"""
import hashlib
import json
import threading
from datetime import date, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from grc.live import utc_now
from grc.registry import ROOT, write_json

FOLDER = ROOT / "out" / "governance"
PENDING = "PENDING_CISO_APPROVAL"
LONGEST = 365  # days: a year later somebody has to look again


def _read(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _message(decision):
    unsigned = {k: v for k, v in decision.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, ensure_ascii=False).encode()


class Signers:
    def __init__(self, people, folder=FOLDER):
        self.people, self.path = people, folder / "signers.json"

    def register(self, user_id, passphrase):
        keys = _read(self.path, {})
        if self.people.get(user_id, {}).get("role") not in ("ciso", "risk_owner"):
            raise ValueError(f"{user_id} is not the CISO or a risk owner")
        if user_id in keys:
            raise ValueError(f"{user_id} already has a key")
        if len(passphrase) < 8:
            raise ValueError("the passphrase needs at least 8 characters")
        key = Ed25519PrivateKey.generate()
        keys[user_id] = {
            "private": key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                         s.BestAvailableEncryption(passphrase.encode())).decode(),
            "public": key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex()}
        write_json(self.path, keys)

    def sign(self, user_id, passphrase, message):
        keys = _read(self.path, {})
        if user_id not in keys:
            raise PermissionError(f"{user_id} has no key yet: python decide.py setup {user_id}")
        try:
            key = s.load_pem_private_key(keys[user_id]["private"].encode(), passphrase.encode())
        except (TypeError, ValueError) as error:
            raise PermissionError("wrong passphrase") from error
        return key.sign(message).hex()

    def valid(self, user_id, signature, message):
        keys = _read(self.path, {})
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[user_id]["public"])).verify(bytes.fromhex(signature), message)
            return True
        except (InvalidSignature, KeyError, TypeError, ValueError):
            return False


class Decisions:
    def __init__(self, live, writer, folder=FOLDER, reviews=None):
        """live: LiveRisk of step 3.8. writer: PolicyWriter of step 3.6. reviews: AfterAction of step 3.10."""
        self.reviews = reviews
        self.live, self.writer, self.path = live, writer, folder / "decisions.json"
        self.people = live.compliance.registry.people
        self.signers, self._lock = Signers(self.people, folder), threading.Lock()

    # ---- asking ----

    def treat(self, risk_id, strategy, by, reason):
        """Mitigate, transfer or avoid. To accept a risk, use accept()."""
        risk = self._known(self.live.register.risks, risk_id, "risk")
        if strategy not in ("mitigate", "transfer", "avoid"):
            raise ValueError("choose mitigate, transfer or avoid. Accepting a risk needs a signature")
        if by != risk["owner"] and self._role(by) != "ciso":
            raise PermissionError(f"only the risk owner {risk['owner']} or the CISO decides about {risk_id}")
        return self._add({"kind": "treat", "target": risk_id, "strategy": strategy}, by, reason, "DECIDED")

    def accept(self, risk_id, by, reason, until):
        self._known(self.live.register.risks, risk_id, "risk")
        now = self._residual(risk_id)
        return self._add({"kind": "accept", "target": risk_id, "until": self._end(until), "risk_when_asked": now},
                         by, reason, PENDING)

    def exception(self, control_id, asset_id, by, reason, until):
        control = self._known(self.live.compliance.controls, control_id, "control")
        if asset_id not in control["assets"]:
            raise ValueError(f"{control_id} does not apply to {asset_id}, so there is nothing to except")
        return self._add({"kind": "exception", "target": control_id, "asset": asset_id, "until": self._end(until)},
                         by, reason, PENDING)

    def policy(self, policy_id, by, reason):
        self._known(self.live.compliance.policies, policy_id, "policy")
        self._learn(_read(self.path, []))
        return self._add({"kind": "policy", "target": policy_id, "text_sha256": self._fingerprint("policy", policy_id)}, by, reason, PENDING)

    def review(self, incident_id, by, reason):
        full_id = self.reviews.find(incident_id)["incident_id"]
        return self._add({"kind": "review", "target": full_id, "text_sha256": self._fingerprint("review", full_id)}, by, reason, PENDING)

    def _add(self, what, by, reason, state):
        self._role(by)
        if not reason.strip():
            raise ValueError("a decision needs a reason")
        with self._lock:
            rows = _read(self.path, [])
            same = ("kind", "target", "asset")
            if state == PENDING and any(r["state"] == PENDING and all(r.get(k) == what.get(k) for k in same) for r in rows):
                raise ValueError("the same request is already waiting for a signature")
            row = {"decision_id": f"D-{len(rows) + 1:04}", **what, "requested_by": by, "reason": reason.strip(),
                   "requested_utc": utc_now(), "state": state}
            write_json(self.path, [*rows, row])
        return row

    # ---- signing ----

    def who_may_sign(self, row):
        allowed = {u for u, p in self.people.items() if p["role"] == "ciso"}
        if row["kind"] == "accept" and self._residual(row["target"])["level"] != "high":
            allowed.add(self.live.register.risks[row["target"]]["owner"])
        return allowed - {row["requested_by"]}

    def sign(self, decision_id, by, passphrase, approve, rationale):
        if not rationale.strip():
            raise ValueError("a signature needs a rationale")
        with self._lock:
            rows = _read(self.path, [])
            self._learn(rows)
            row = self._known({r["decision_id"]: r for r in rows}, decision_id, "decision")
            if row["state"] != PENDING:
                raise ValueError(f"{decision_id} is not waiting for a signature")
            if by not in self.who_may_sign(row):
                raise PermissionError(f"{by} may not sign this. Allowed: {', '.join(sorted(self.who_may_sign(row))) or 'nobody, another person must ask'}")
            if approve:
                stale = self._stale(row)
                if stale:
                    raise ValueError(f"{stale}. Reject this request and ask again")
            row |= {"state": "APPROVED" if approve else "REJECTED", "signed_by": by, "rationale": rationale.strip(),
                    "signed_utc": utc_now()}
            row["signature"] = self.signers.sign(by, passphrase, _message(row))
            write_json(self.path, rows)
        return row

    # ---- reading ----

    def all(self):
        """Every decision with what it is worth today."""
        rows = _read(self.path, [])
        self._learn(rows)
        return [{**r, "today": self._today(r)} for r in rows]

    def _learn(self, rows):
        """Signed reviews write their recommendations into the standards, so those standards need a new approval."""
        if self.reviews:
            signed = [r["target"] for r in rows if r["kind"] == "review" and self._today(r) == "valid"]
            self.writer.lessons = self.reviews.lessons(dict.fromkeys(signed))

    def policy_approvals(self):
        return self._approved("policy")

    def review_approvals(self):
        return self._approved("review")

    def _approved(self, kind):
        return {r["target"]: r for r in self.all() if r["kind"] == kind and r["today"] == "valid"}

    def _today(self, row):
        if row["state"] in (PENDING, "DECIDED"):
            return "waiting" if row["state"] == PENDING else "valid"
        if not self.signers.valid(row.get("signed_by"), row.get("signature"), _message(row)):
            return "TAMPERED: the signature does not match"
        return "rejected" if row["state"] == "REJECTED" else self._stale(row) or "valid"

    def _stale(self, row):
        """Why an approval no longer counts, or None."""
        if row.get("until") and row["until"] < date.today().isoformat():
            return f"EXPIRED on {row['until']}"
        if row["kind"] == "accept":
            now, then = self._residual(row["target"]), row["risk_when_asked"]
            if now["threat"] > then["threat"] or now["weakness"] > then["weakness"]:
                return f"REVIEW NEEDED: the risk is higher than what was accepted ({then['score']} -> {now['score']})"
        if row["kind"] == "review" and row["target"] not in [i["incident_id"] for i in self.live.incidents]:
            return "REVIEW NEEDED: this incident is not in the register now"  # after serve.py --fresh
        if row["kind"] in ("policy", "review") and row["text_sha256"] != self._fingerprint(row["kind"], row["target"]):
            return "REVIEW NEEDED: the text changed"
        return None

    # ---- small helpers ----

    def _residual(self, risk_id):
        return self.live.scores()[risk_id]["stages"]["residual"]

    def _fingerprint(self, kind, target):
        if kind == "review":
            return self.reviews.fingerprint(target)
        texts = [self.writer.write(target, tier) for tier in (1, 2, 3)]
        return hashlib.sha256("\n".join(texts).encode()).hexdigest()

    def _role(self, user_id):
        return self._known(self.people, user_id, "person")["role"]

    @staticmethod
    def _known(rows, key, what):
        if key not in rows:
            raise ValueError(f"unknown {what} {key}")
        return rows[key]

    @staticmethod
    def _end(until):
        try:
            end = date.fromisoformat(until)
        except ValueError as error:
            raise ValueError("the end date must look like 2027-06-30") from error
        if not date.today() < end <= date.today() + timedelta(days=LONGEST):
            raise ValueError(f"the end date must be in the future and within {LONGEST} days")
        return end.isoformat()
