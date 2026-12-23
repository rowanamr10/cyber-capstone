"""The GRC web API. 3.1: API-01 (SRS M01-02). 3.2: frameworks and search (M08-01)."""
from fastapi import FastAPI, HTTPException, Query

from grc.knowledge import load_frameworks
from grc.registry import Registry
from grc.search import build_index


def create_app(registry=None, frameworks=None, index=None):
    registry = registry or Registry()
    frameworks = frameworks or load_frameworks()
    index = index or build_index(frameworks)
    app = FastAPI(title="GRC platform (CNC 419)", version="1.0")

    @app.get("/api/v1/assets/profile", summary="API-01: asset criticality for the Red and Blue Teams")
    def assets_profile():
        # Only the contract fields. Owners, values and dependencies stay inside GRC.
        return registry.profiles

    @app.get("/api/v1/frameworks", summary="The loaded frameworks")
    def list_frameworks():
        return [{**{k: v for k, v in f.items() if k != "requirements"}, "requirement_count": len(f["requirements"])}
                for f in frameworks.values()]

    @app.get("/api/v1/requirements/search", summary="Find requirements by words and by meaning")
    def search(q: str = Query(min_length=2), framework: str | None = None, top: int = Query(5, ge=1, le=50)):
        if framework and framework not in frameworks:
            raise HTTPException(404, f"unknown framework {framework}")
        return index.search(q, framework, top)

    return app
