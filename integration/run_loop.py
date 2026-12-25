"""The three projects as one platform (the bonus).

  python run_loop.py                   run the closed loop; it asks for your approval in the middle
  python run_loop.py --approve Rowan   the same without the question (for a quick check)
  python run_loop.py --llm             Claude writes the incident summaries (needs a key, costs money)
  python run_loop.py --grc URL        use a GRC already running (e.g. its Docker container) instead of starting one
  python run_loop.py --stay            keep GRC open afterwards, so you can see the result in the dashboard
Every run writes its own folder in out/.
"""
import argparse
from datetime import datetime, timezone

from loop import ROOT
from loop.scenario import Scenario, start_grc


def ask(question):
    try:
        return input(f"  {question}\n  Type your name to approve, or press Enter to refuse: ")
    except EOFError:
        return ""


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--approve", metavar="NAME")
    p.add_argument("--llm", action="store_true")
    p.add_argument("--stay", action="store_true")
    p.add_argument("--port", type=int, default=8000, help="port of the GRC server to start")
    p.add_argument("--grc", metavar="URL", help="a GRC already running; do not start one")
    a = p.parse_args()
    out = ROOT / "out" / datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    (out / "grc").mkdir(parents=True)
    server = None
    if a.grc:
        url = a.grc.rstrip("/")
        print(f"Using the GRC already running at {url}")
    else:
        print("Starting GRC ...")
        server, url = start_grc(out / "grc", a.port)
    ask_llm = None
    if a.llm:
        from pipeline.llm import claude_summarize as ask_llm
    result = Scenario(out, url, (lambda question: a.approve) if a.approve else ask, ask_llm=ask_llm).run()

    moments = list(result["risks"])
    print(f"\nRisk score (0-100)   {''.join(f'{m:>22}' for m in moments)}")
    for risk_id, first in result["risks"]["before"].items():
        row = [result["risks"][m][risk_id] for m in moments]
        if len(set(row)) > 1:
            print(f"  {risk_id:<19}{''.join(f'{v:>22}' for v in row)}")
    print(f"\nExercise run {result['run_id']}\nTimed log and all records: {out}")
    if a.stay:
        print(f"\nDashboard: {url}/   (Ctrl+C to stop)")
        try:
            while True:
                input()
        except (KeyboardInterrupt, EOFError):
            pass
    if server:
        server.should_exit = True


if __name__ == "__main__":
    main()
