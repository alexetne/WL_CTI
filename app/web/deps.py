"""Dépendances web : IP client, session serveur, CSRF, permissions, rendu des gabarits.

Contraintes SQLite (BEGIN IMMEDIATE) : toute lecture prend le verrou d'écriture jusqu'au
commit/rollback. `current_user` termine donc toujours sa transaction : les routes démarrent
« propres » et les services enveloppés dans `_tx` n'ont rien en attente."""
import hashlib
import hmac
import ipaddress
import threading
import time
from collections import deque
from pathlib import Path

from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape

from app import policy
from app.config import Settings, get_settings
from app.db import get_db
from app.models import Session, User
from app.security import password_expired
from app.timeutil import utcnow

COOKIE_NAME = "wl_session"
LAST_SEEN_THROTTLE_SECONDS = 60
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
FORCED_CHANGE_PATHS = ("/account/password", "/logout")
GENERIC_LOGIN_ERROR = "Identifiants invalides ou compte indisponible."

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _csrf_field(token: str) -> Markup:
    return Markup('<input type="hidden" name="csrf_token" value="{}">').format(escape(token))


templates.env.globals["csrf_field"] = _csrf_field


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def is_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request", "").lower() == "true"


# --------------------------------------------------------------------- IP client

def _ip_or_none(value: str):
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def client_ip(request: Request, settings: Settings) -> str:
    """IP du client. X-Forwarded-For n'est cru que si la connexion vient d'un proxy approuvé ;
    on le parcourt de la droite et on renvoie la première adresse non approuvée."""
    host = request.client.host if request.client else ""
    nets = []
    for p in settings.trusted_proxies:
        try:
            nets.append(ipaddress.ip_network(p.strip(), strict=False))
        except ValueError:
            continue

    def trusted(addr) -> bool:
        return addr is not None and any(addr.version == n.version and addr in n for n in nets)

    if not trusted(_ip_or_none(host)):
        return host
    xff = request.headers.get("x-forwarded-for", "")
    for part in reversed([p for p in xff.split(",") if p.strip()]):
        addr = _ip_or_none(part)
        if addr is None:
            return host  # valeur invalide : on ne la recopie pas dans les journaux
        if not trusted(addr):
            return str(addr)
    return host


# ------------------------------------------------------------- limite par IP

class RateLimiter:
    """Fenêtre glissante en mémoire (un seul processus)."""

    def __init__(self, limit: int = 20, window_seconds: int = 300):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self._hits) > 10000:  # borne la mémoire
                for k in [k for k, v in self._hits.items() if not v or now - v[-1] > self.window]:
                    del self._hits[k]
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


# ------------------------------------------------------------------ rendu

def render(request: Request, name: str, ctx: dict | None = None, status_code: int = 200):
    context = {
        "user": getattr(request.state, "user", None),
        "csrf_token": getattr(request.state, "csrf_token", ""),
        "flash": None,
    }
    context.update(ctx or {})
    return templates.TemplateResponse(request, name, context, status_code=status_code)


# --------------------------------------------------------------- session

def _deny(request: Request, to: str = "/login") -> HTTPException:
    if is_htmx(request):
        return HTTPException(status_code=401, headers={"HX-Redirect": to})
    return HTTPException(status_code=303, headers={"Location": to})


def _load_session(request: Request, db, settings: Settings):
    """Retourne (user, session, changement_de_mot_de_passe_requis) ; termine la transaction."""
    try:
        raw = request.cookies.get(COOKIE_NAME)
        if not raw:
            raise _deny(request)
        sess = db.get(Session, sha256_hex(raw))
        if sess is None or sess.revoked:
            raise _deny(request)
        now = utcnow()
        idle = (now - sess.last_seen_at).total_seconds()
        if idle > settings.session_idle_minutes * 60:
            raise _deny(request)
        user = db.get(User, sess.user_id)
        if user is None or not policy.is_active(user):
            raise _deny(request)
        if idle >= LAST_SEEN_THROTTLE_SECONDS:
            sess.last_seen_at = now
        forced = bool(user.must_change_password) or password_expired(user, settings)
        db.commit()
        return user, sess, forced
    except BaseException:
        db.rollback()
        raise


async def _submitted_csrf(request: Request) -> str:
    token = request.headers.get("X-CSRF-Token")
    if token:
        return token
    ctype = request.headers.get("content-type", "")
    if ctype.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
        form = await request.form()
        value = form.get("csrf_token")
        if isinstance(value, str):
            return value
    return ""


async def current_user(request: Request, db=Depends(get_db),
                       settings: Settings = Depends(get_settings)) -> User:
    user, sess, forced = await run_in_threadpool(_load_session, request, db, settings)
    request.state.user = user
    request.state.session = sess
    request.state.csrf_token = sess.csrf_token
    # CSRF : automatique pour toute requête authentifiée non sûre (/login, /forgot et
    # /reset n'ont pas de session : voir app/web/auth.py)
    if request.method not in SAFE_METHODS:
        submitted = await _submitted_csrf(request)
        if not hmac.compare_digest(submitted.encode(), sess.csrf_token.encode()):
            raise HTTPException(status_code=403, detail="Jeton CSRF invalide ou manquant.")
    if forced and request.url.path not in FORCED_CHANGE_PATHS:
        raise _deny(request, "/account/password")
    return user


def require(perm: str):
    """Fabrique de dépendance : utilisateur authentifié ayant la permission, sinon 403."""
    def dep(user: User = Depends(current_user), db=Depends(get_db)) -> User:
        try:
            ok = policy.has(user, perm)
        finally:
            db.commit()  # la lecture des permissions ouvre une transaction (rien en attente)
        if not ok:
            raise HTTPException(status_code=403,
                                detail="Vous n'avez pas le droit d'accéder à cette page.")
        return user
    return dep
