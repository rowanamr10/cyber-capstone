"""The platform: python run_dashboard.py [--port 8080] [--fresh]

Opens http://127.0.0.1:8080/. It listens on this computer only. Ctrl+C stops it.
The register, the decisions and the log are kept in out/platform/. --fresh starts with an empty register (the old folder
is renamed, not deleted).
"""
import argparse
import threading
import webbrowser

import uvicorn

from loop import ROOT
from loop.dashboard import Console, create_app

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--fresh", action="store_true")
    a = p.parse_args()
    kept = ROOT / "out" / "platform"
    if a.fresh and kept.exists():
        kept.rename(kept.with_name(f"platform-old-{int(kept.stat().st_mtime)}"))
    print("Starting ...")
    console, url = Console(), f"http://127.0.0.1:{a.port}/"
    print(f"Platform: {url}   (Ctrl+C to stop)")
    if not a.no_browser:
        threading.Timer(1.5, webbrowser.open, [url]).start()
    try:
        uvicorn.run(create_app(console), host="127.0.0.1", port=a.port, log_level="warning")
    finally:
        console.close()
