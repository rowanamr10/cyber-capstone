"""Start the GRC platform: python serve.py [--port 8000] [--fresh] [--host 127.0.0.1]

Evidence from Red and Blue is kept in out/live.json. --fresh starts without it (the old file is renamed, not deleted).

It listens on this computer only (127.0.0.1). --host is for Docker: there is no login, so do not open it to a network.
"""
import argparse

import uvicorn

from grc.api import create_app
from grc.live import STORE
from grc.registry import Registry

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--fresh", action="store_true")
    p.add_argument("--host", default="127.0.0.1")
    args = p.parse_args()
    port = args.port
    if args.fresh and STORE.exists():
        STORE.replace(STORE.with_name(f"live-{int(STORE.stat().st_mtime)}.json"))

    registry = Registry()
    print(f"{registry.organization['name']} (synthetic): {len(registry.assets)} assets, {len(registry.people)} people")
    for a in sorted(registry.assets.values(), key=lambda a: a["criticality_tier"]):
        owner = registry.people[a["owner"]]["name"]
        print(f"  tier {a['criticality_tier']}  {a['asset_id']:<11} {a['name']:<26} owner: {owner}")
    print(f"\nDashboard:         http://127.0.0.1:{port}/")
    print(f"API documentation: http://127.0.0.1:{port}/docs   (Ctrl+C to stop)\n")
    uvicorn.run(create_app(registry, live_file=STORE), host=args.host, port=port, log_level="info")
