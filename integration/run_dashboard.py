"""One dashboard for the three projects: python run_dashboard.py [--port 8080]

Opens http://127.0.0.1:8080/ with the status of Red, Blue and GRC, the trace of the last run, and buttons for the
closed loop, the evasion round, the operations run and the Docker lab. It listens on this computer only. Ctrl+C stops it.
"""
import argparse
import threading
import webbrowser

import uvicorn

from loop.dashboard import Console, create_app

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--no-browser", action="store_true")
    a = p.parse_args()
    print("Starting ...")
    console, url = Console(), f"http://127.0.0.1:{a.port}/"
    print(f"Dashboard: {url}   (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(1.5, webbrowser.open, [url]).start()
    try:
        uvicorn.run(create_app(console), host="127.0.0.1", port=a.port, log_level="warning")
    finally:
        console.close()
