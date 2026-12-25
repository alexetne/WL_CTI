from fastapi import FastAPI

from app import config
from app.config import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is not None:
        config.set_settings(settings)
    app = FastAPI(title="WL CTI")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
