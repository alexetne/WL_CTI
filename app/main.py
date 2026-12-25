import logging
from contextlib import asynccontextmanager

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from markupsafe import escape
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import config, jobs
from app.audit import Actions, log_event
from app.config import Settings
from app.db import SessionLocal, init_db
from app.policy import seed_roles
from app.services import users
from app.web import auth as auth_web
from app.web.deps import is_htmx, render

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

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        headers = dict(getattr(exc, "headers", None) or {})
        if 300 <= exc.status_code < 400 or (is_htmx(request) and exc.status_code == 401):
            return Response(status_code=exc.status_code, headers=headers)
        messages = {403: "Accès refusé.", 404: "Page introuvable."}
        message = exc.detail if exc.status_code == 403 else messages.get(exc.status_code, "Erreur.")
        if is_htmx(request):
            # fragment affiché dans #banners (htmx est configuré pour échanger les 403/404)
            headers.update({"HX-Retarget": "#banners", "HX-Reswap": "innerHTML"})
            return HTMLResponse(f'<div class="banner error" role="alert">{escape(message)}</div>',
                                status_code=exc.status_code, headers=headers)
        if "application/json" in request.headers.get("accept", ""):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code,
                                headers=headers)
        resp = render(request, "error.html", {"status": exc.status_code, "message": message},
                      status_code=exc.status_code)
        for k, v in headers.items():
            resp.headers[k] = v
        return resp

    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    app.include_router(auth_web.router)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
