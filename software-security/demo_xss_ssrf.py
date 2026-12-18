"""
Live demo for Step 1.4b against Juice Shop:
  1. XSS: prove a DOM XSS really executes, via a headless-browser callback.
  2. SSRF/XSS listener: show the OOB listener catching the browser's call.

Needs:  pip install playwright  &&  playwright install chromium
Juice Shop must be running on http://127.0.0.1:3000.
"""
from urllib.parse import quote

from agent.oob import OOBListener
from agent.browser import verify_xss

BASE = "http://127.0.0.1:3000"
listener = OOBListener()
print("OOB listener at", listener.url)

# Juice Shop's search box reflects the term into the DOM (a known XSS sink).
def inject(payload: str) -> str:
    return f"{BASE}/#/search?q={quote(payload)}"

result = verify_xss(BASE, listener, inject, timeout=10)
print("XSS verified:", result.verified)
print("Evidence   :", result.evidence)

listener.close()
