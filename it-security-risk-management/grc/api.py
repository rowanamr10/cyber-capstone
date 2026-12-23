"""The GRC web API. Step 3.1 has API-01 (SRS M01-02); later steps add findings and incidents."""
from fastapi import FastAPI

from grc.registry import Registry


def create_app(registry=None):
    registry = registry or Registry()
    app = FastAPI(title="GRC platform (CNC 419)", version="1.0")

    @app.get("/api/v1/assets/profile", summary="API-01: asset criticality for the Red and Blue Teams")
    def assets_profile():
        # Only the contract fields. Owners, values and dependencies stay inside GRC.
        return registry.profiles

    return app
