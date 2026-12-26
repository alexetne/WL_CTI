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
from app.web import account as account_web
from app.web import admin as admin_web
from app.web import auth as auth_web
from app.web import entries as entries_web
from app.web import inbox as inbox_web
from app.web import logs as logs_web
from app.web import status as status_web
from app.web.deps import is_htmx, render

logger = logging.getLogger("app.main")


MIN_SECRET_KEY_LENGTH = 32
# valeurs d'exemple connues : défaut du code et valeur de .env.example
PLACEHOLDER_SECRET_KEYS = frozenset({Settings.model_fields["secret_key"].default,
                                     "A-REMPLACER-par-une-cle-generee"})


def check_secret_key(s: Settings) -> None:
    """Refuse de démarrer avec une clé d'exemple ou une clé trop courte."""
    key = s.secret_key.strip()
    if key in PLACEHOLDER_SECRET_KEYS or len(s.secret_key) < MIN_SECRET_KEY_LENGTH:
        raise RuntimeError(
            f"SECRET_KEY absente, par défaut ou trop courte (minimum {MIN_SECRET_KEY_LENGTH} "
            "caractères). Générez-en une : python -c \"import secrets;"
            "print(secrets.token_urlsafe(48))\" puis renseignez SECRET_KEY dans .env.")


def warn_config(s: Settings) -> None:
    if s.app_base_url.rstrip("/") == Settings.model_fields["app_base_url"].default:
        logger.warning("APP_BASE_URL a encore sa valeur par défaut (%s) : les liens des mails "
                       "seront faux et, avec COOKIE_SECURE actif, le garde d'origine rejettera "
                       "les navigateurs. Renseignez APP_BASE_URL.", s.app_base_url)


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is not None:
        config.set_settings(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        s = config.get_settings()
        check_secret_key(s)
        warn_config(s)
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
        """Règle pour les tâches suivantes : 403/404 seulement via HTTPException ; erreurs de
        validation HTMX renvoyées en 200 avec fragment. (app.js n'autorise l'échange d'une
        réponse 4xx que si elle porte HX-Retarget, ce que fait ce gestionnaire.)"""
        headers = dict(getattr(exc, "headers", None) or {})
        if 300 <= exc.status_code < 400 or (is_htmx(request) and exc.status_code == 401):
            return Response(status_code=exc.status_code, headers=headers)
        messages = {403: "Accès refusé.", 404: "Page introuvable."}
        message = exc.detail if exc.status_code == 403 else messages.get(exc.status_code, "Erreur.")
        if is_htmx(request):
            # fragment affiché dans #banners (app.js autorise l'échange de cette réponse 4xx)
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
    app.include_router(entries_web.router)
    app.include_router(inbox_web.router)
    app.include_router(logs_web.router)
    app.include_router(account_web.router)
    app.include_router(admin_web.router)
    app.include_router(status_web.router)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    return app
