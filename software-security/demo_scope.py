"""Quick live check: one request to Juice Shop is allowed, one to the internet is blocked."""
from agent.execution import ScopedClient, OutOfScopeError

client = ScopedClient(audit_log="audit_log.jsonl")
print("Exercise run:", client.exercise_run_id)

r = client.get("http://127.0.0.1:3000/rest/products/search?q=apple")
print("Juice Shop ->", r.status_code, "|", len(r.json()["data"]), "products found")

try:
    client.get("http://8.8.8.8/")
except OutOfScopeError as e:
    print("Internet  -> BLOCKED:", e)

client.close()
print("See audit_log.jsonl for the record of both requests.")
