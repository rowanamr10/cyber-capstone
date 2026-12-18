"""
Live demo for Step 1.3: create two test accounts in Juice Shop, log in,
and save what the agent learned into its memory (agent_state.db).
Two accounts are needed later to prove IDOR/BOLA (user A reading user B's data).
"""
import json

from agent.execution import ScopedClient
from agent.state import StateStore

BASE = "http://127.0.0.1:3000"
ACCOUNTS = {
    "user_a": ("red.user.a@lab.local", "LabPassA123!"),
    "user_b": ("red.user.b@lab.local", "LabPassB123!"),
}

client = ScopedClient(audit_log="audit_log.jsonl")
state = StateStore(client.exercise_run_id, "agent_state.db")
print("Exercise run:", client.exercise_run_id)

register = f"{BASE}/api/Users"
login = f"{BASE}/rest/user/login"
state.add_endpoint("POST", register, ["email", "password"], source="manual")
state.add_endpoint("POST", login, ["email", "password"], source="manual")

for label, (email, password) in ACCOUNTS.items():
    r = client.post(register, json={
        "email": email, "password": password, "passwordRepeat": password,
        "securityQuestion": {"id": 1}, "securityAnswer": "lab",
    })
    print(f"register {label}: {r.status_code} ({'created' if r.status_code == 201 else 'already exists'})")

    r = client.post(login, json={"email": email, "password": password})
    token = r.json()["authentication"]["token"]
    state.save_credential(label, "jwt", token)
    print(f"login    {label}: {r.status_code}, token saved ({token[:15]}...)")

print("\nWhat the LLM is allowed to see (no token values):")
print(json.dumps(state.summary_for_llm(), indent=2))
state.close()
client.close()
