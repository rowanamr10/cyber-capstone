"""
Single entry point for the Software Security (CNC 418) Red Team agent (Step 1.10).

    python run.py                 # offline: in-process lab, no Docker/network (reliable demo)
    python run.py --live          # live: against the real Juice Shop lab
    python run.py --live --target http://127.0.0.1:3000 --out out

Offline mode runs the full pipeline (plan -> attack -> verify -> chain -> export)
against an in-process stand-in, so it always produces artifacts for the demo
video. Live mode uses the ScopedClient (hard-coded lab allowlist) against the
running Juice Shop container.

Live mode expects:
  - the lab up:            cd lab && docker compose up -d     (Juice Shop on :3000)
  - Playwright browser:    playwright install chromium        (for XSS/SSRF)
  - the two test accounts seeded and their secrets known (see demo_state.py).
A live step that cannot be verified is reported honestly; it never becomes a
false finding.
"""

import argparse
import json
import uuid

from agent.state import StateStore
from agent.runner import execute_run
from agent.orchestrator import load_assets, DEFAULT_ASSETS


def main() -> None:
    ap = argparse.ArgumentParser(description="CNC 418 Red Team agent")
    ap.add_argument("--live", action="store_true",
                    help="run against the real Juice Shop lab (default: offline)")
    ap.add_argument("--target", default="http://127.0.0.1:3000",
                    help="base URL of the live target")
    ap.add_argument("--assets", default=None,
                    help="assets source: a JSON file, or an API-01 URL (live)")
    ap.add_argument("--out", default="out", help="output folder for the artifacts")
    args = ap.parse_args()

    run_id = str(uuid.uuid4())
    state = StateStore(run_id, db_path="agent_state.db")
    mode = "live" if args.live else "offline"
    print(f"=== CNC 418 Red Team run ({mode}) | run_id={run_id} ===")

    if args.live:
        from agent.execution import ScopedClient
        from agent.oob import OOBListener
        from agent.llm_client import LLMClient

        client = ScopedClient(exercise_run_id=run_id)
        listener = OOBListener()                       # 127.0.0.1, for XSS/SSRF
        llm = LLMClient()                              # planner only; offline if no key
        print(f"    LLM planner: {'online' if llm.online else 'offline (heuristic)'}")
        assets = load_assets(args.assets or DEFAULT_ASSETS, client)
        # The mock profiles use Docker-internal IPs (172.20.0.x) that the host
        # cannot reach; the lab publishes Juice Shop on --target. Point ONLY the
        # web/app endpoints (the http:// assets) at the running container; the
        # infrastructure assets (bare IPs: DC, firewall, Linux host) are left as
        # they are, so the allowlist blocks them and we never mis-attribute a web
        # bug to a firewall.
        if not (args.assets and str(args.assets).startswith("http")):
            for a in assets:
                if str(a.get("ip_or_url", "")).startswith("http"):
                    a["ip_or_url"] = args.target
        print(f"    Target: {args.target}")
        ask_llm = None                                 # wire a live chatbot here if present
        creds = {}                                     # seed via a login step for live IDOR/BOLA
        chain = None                                   # a live chain needs real session handling
        try:
            findings, summary = execute_run(
                assets, client, state, exercise_run_id=run_id, listener=listener,
                ask_llm=ask_llm, llm=llm, creds=creds, out_dir=args.out,
                chain=chain, mode=mode, target=args.target)
        finally:
            listener.close()
            client.close()
    else:
        from agent.llm_client import LLMClient
        from agent.offline_lab import (OfflineLab, offline_creds, offline_ask_llm,
                                       build_offline_chain)

        client = OfflineLab()
        llm = LLMClient()                              # offline unless a key is set
        print(f"    LLM planner: {'online' if llm.online else 'offline (heuristic)'}")
        assets = load_assets(args.assets or DEFAULT_ASSETS)
        # realistic: remember the two accounts' sessions (labels only to the LLM)
        state.save_credential("user_a", "jwt", "eyJ.offline.a")
        state.save_credential("user_b", "jwt", "eyJ.offline.b")
        findings, summary = execute_run(
            assets, client, state, exercise_run_id=run_id,
            ask_llm=offline_ask_llm, llm=llm, creds=offline_creds(),
            out_dir=args.out, chain=build_offline_chain(args.target),
            mode=mode, target=args.target)

    state.close()
    print("\n=== Summary ===")
    print(json.dumps(summary, indent=2))
    print(f"\nExported {summary['findings_exported']} verified finding(s); "
          f"false-positive rate {summary['false_positive_rate']}.")


if __name__ == "__main__":
    main()
