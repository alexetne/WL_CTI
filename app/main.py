import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app import config, jobs
from app.audit import Actions, log_event
from app.config import Settings
from app.db import SessionLocal, init_db
from app.policy import seed_roles
from app.services import users

logger = logging.getLogger("app.main")


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is not None:
        config.set_settings(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        s = config.get_settings()
        s.data_dir.mkdir(parents=True, exist_ok=True)
        init_db(f"sqlite:///{s.data_dir / 'wl.db'}")
        db = SessionLocal()
        try:
            seed_roles(db)
            db.commit()
        finally:
            db.close()
        db = SessionLocal()
        try:
            users.bootstrap_admin(db, s)
        finally:
            db.close()
        db = SessionLocal()
        try:
            log_event(db, actor=None, action=Actions.SYSTEM_STARTED)
            db.commit()
        finally:
            db.close()
        jobs.run_reconcile()
        scheduler = None
        app.state.scheduler = None
        if s.scheduler_enabled:
            scheduler = jobs.build_scheduler(s)
            scheduler.start()
            app.state.scheduler = scheduler
        try:
            yield
        finally:
            if scheduler is not None:
                scheduler.shutdown(wait=False)
            app.state.scheduler = None

    app = FastAPI(title="WL CTI", lifespan=lifespan)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
