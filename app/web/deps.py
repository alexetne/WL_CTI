"""Dépendances web : IP client, session serveur, CSRF, permissions, rendu des gabarits.

Contraintes SQLite (BEGIN IMMEDIATE) : toute lecture prend le verrou d'écriture jusqu'au
commit/rollback. `current_user` termine donc toujours sa transaction : les routes démarrent
« propres » et les services enveloppés dans `_tx` n'ont rien en attente."""
import hashlib
import hmac
import ipaddress
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from markupsafe import Markup, escape

from app import policy
from app.netutil import unmap_address, unmap_network
from app.config import Settings, get_settings
from app.db import get_db
from app.models import AppState, Session, User
from app.security import password_expired
from app.timeutil import to_local, utcnow

COOKIE_NAME = "wl_session"
LAST_SEEN_THROTTLE_SECONDS = 60
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
NAV_PERMISSIONS = ("entry.read", "log.read_own", "log.read_team", "log.read_all", "user.manage",
                   "team.manage", "role.manage", "review.users", "system.status",
                   "system.force_overwrite")
FORCED_CHANGE_PATHS = ("/account/password", "/logout")
GENERIC_LOGIN_ERROR = "Identifiants invalides ou compte indisponible."

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _csrf_field(token: str) -> Markup:
    return Markup('<input type="hidden" name="csrf_token" value="{}">').format(escape(token))


templates.env.globals["csrf_field"] = _csrf_field


def _local_dt(value) -> str:
    """UTC naïf -> « JJ/MM/AAAA HH:MM » à l'heure locale ; vide si absent."""
    return to_local(value).strftime("%d/%m/%Y %H:%M") if value else ""


templates.env.filters["dt"] = _local_dt


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def is_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request", "").lower() == "true"


# --------------------------------------------------------------------- IP client

def _ip_or_none(value: str):
    """Adresse IP d'un saut XFF ; accepte « ip:port », « [ipv6] » et « [ipv6]:port »."""
    value = value.strip()
    if value.startswith("["):
        value = value[1:].split("]", 1)[0]
    elif value.count(":") == 1:
        value = value.split(":", 1)[0]
    try:
        return unmap_address(ipaddress.ip_address(value))  # ::ffff:a.b.c.d -> a.b.c.d
    except ValueError:
        return None


def client_ip(request: Request, settings: Settings) -> str:
    """IP du client. X-Forwarded-For n'est cru que si la connexion vient d'un proxy approuvé ;
    on le parcourt de la droite et on renvoie la première adresse non approuvée."""
    host = request.client.host if request.client else ""
    nets = []
    for p in settings.trusted_proxies:
        try:
            nets.append(unmap_network(ipaddress.ip_network(p.strip(), strict=False)))
        except ValueError:
            continue

    def trusted(addr) -> bool:
        return addr is not None and any(addr.version == n.version and addr in n for n in nets)

    peer = _ip_or_none(host)
    if not trusted(peer):
        return str(peer) if peer is not None else host
    xff = request.headers.get("x-forwarded-for", "")
    for part in reversed([p for p in xff.split(",") if p.strip()]):
        addr = _ip_or_none(part)
        if addr is None:
            return host  # valeur invalide : on ne la recopie pas dans les journaux
        if not trusted(addr):
            return str(addr)
    return str(peer)


# ------------------------------------------------------------- limite par IP

def ip_key(ip: str) -> str:
    """Clé de limitation : les clients IPv6 sont regroupés par /64."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


class RateLimiter:
    """Fenêtre glissante en mémoire (un seul processus), bornée à `max_keys` clés
    (la plus ancienne est évincée) avec un nettoyage périodique des clés expirées."""

    CLEANUP_EVERY = 500

    def __init__(self, limit: int = 20, window_seconds: int = 300, max_keys: int = 10000):
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        self._hits: OrderedDict[str, deque] = OrderedDict()
        self._lock = threading.Lock()
        self._calls = 0

    def _prune(self, key: str, now: float) -> deque:
        q = self._hits.get(key)
        if q is None:
            return deque()
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def _tick(self, now: float) -> None:
        self._calls += 1
        if self._calls % self.CLEANUP_EVERY == 0:
            for k in [k for k, v in self._hits.items() if not v or now - v[-1] > self.window]:
                del self._hits[k]

    def blocked(self, key: str) -> bool:
        """Limite atteinte ? (ne compte pas d'essai)"""
        now = time.monotonic()
        with self._lock:
            self._tick(now)
            return len(self._prune(key, now)) >= self.limit

    def hit(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            q.append(now)
            self._hits[key] = q
            self._hits.move_to_end(key)
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)

    def try_acquire(self, key: str) -> bool:
        """Réserve atomiquement un essai ; False si la limite est atteinte."""
        now = time.monotonic()
        with self._lock:
            self._tick(now)
            q = self._prune(key, now)
            if len(q) >= self.limit:
                return False
            q.append(now)
            self._hits[key] = q
            self._hits.move_to_end(key)
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)
            return True

    def refund(self, key: str) -> None:
        """Rend un essai réservé (connexion réussie)."""
        with self._lock:
            q = self._hits.get(key)
            if q:
                q.pop()

    def allow(self, key: str) -> bool:
        """Compte l'essai et dit s'il est permis."""
        if self.blocked(key):
            return False
        self.hit(key)
        return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


# ------------------------------------------- garde d'origine (POST sans session)

def _origin_of(url: str) -> str:
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = p.port
    if port is None or (p.scheme, port) in (("http", 80), ("https", 443)):
        return f"{p.scheme}://{host}"
    return f"{p.scheme}://{host}:{port}"


def origin_guard(request: Request, settings: Settings = Depends(get_settings)) -> None:
    """Pour /login, /forgot et /reset/* (pas de session, donc pas de jeton CSRF) : refuse un POST
    dont l'en-tête Origin n'est pas celui de APP_BASE_URL, ou venant d'un autre site."""
    if request.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
        raise HTTPException(status_code=403, detail="Requête inter-sites refusée.")
    origin = request.headers.get("Origin")
    if origin is not None:
        try:
            same = _origin_of(origin) == _origin_of(settings.app_base_url)
        except ValueError:
            same = False
        if not same:
            raise HTTPException(status_code=403, detail="Origine de la requête refusée.")


# ------------------------------------------------------------------ rendu

def render(request: Request, name: str, ctx: dict | None = None, status_code: int = 200):
    """Rend un gabarit avec `user`, `csrf_token` et `nav` (booléens de permissions, voir
    NAV_PERMISSIONS). Les gabarits rendus par le gestionnaire d'erreurs n'ont que
    `request.state.user` avec ses attributs scalaires déjà chargés : aucun chargement
    paresseux (relations, permissions) ni requête n'y est permis."""
    context = {
        "user": getattr(request.state, "user", None),
        "nav": getattr(request.state, "nav", {}),
        "csrf_token": getattr(request.state, "csrf_token", ""),
        "banner": getattr(request.state, "banner", None),
        "flash": None,
    }
    context.update(ctx or {})
    return templates.TemplateResponse(request, name, context, status_code=status_code)


# ---------------------------------------------------------- bandeau global

BANNER_KEYS = ("file.blocked", "file.last_error", "mail.last_error")


def banner_state(db) -> dict | None:
    """État du bandeau global, lu avec la session de la requête (jamais une seconde session :
    BEGIN IMMEDIATE). None si tout va bien. N'ouvre ni ne termine de transaction lui-même."""
    values = dict(db.execute(
        select(AppState.key, AppState.value).where(AppState.key.in_(BANNER_KEYS))).all())
    state = {"file_blocked": values.get("file.blocked") == "true",
             "file_error": values.get("file.last_error") or "",
             "mail_error": values.get("mail.last_error") or ""}
    return state if any(state.values()) else None


# --------------------------------------------------------------- session

def _deny(request: Request, to: str = "/login") -> HTTPException:
    if is_htmx(request):
        return HTTPException(status_code=401, headers={"HX-Redirect": to})
    return HTTPException(status_code=303, headers={"Location": to})


def _load_session(request: Request, db, settings: Settings):
    """Retourne (user, session, changement_requis, permissions, bandeau) ; termine la
    transaction."""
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
        perms = policy.permissions_of(user)
        banner = banner_state(db)
        db.commit()
        return user, sess, forced, perms, banner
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
    """Utilisateur authentifié (session serveur, inactivité, état du compte, CSRF, changement
    de mot de passe forcé). Termine toujours sa transaction et pose sur `request.state` :
    `user` (attributs scalaires chargés, utilisable après la fermeture de la session),
    `session`, `csrf_token`, `nav` (dict de booléens, clés = NAV_PERMISSIONS) et `banner`
    (état du bandeau global, voir `banner_state`)."""
    user, sess, forced, perms, banner = await run_in_threadpool(_load_session, request, db,
                                                                settings)
    request.state.nav = {p: p in perms for p in NAV_PERMISSIONS}
    request.state.banner = banner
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


def require_any(*perms: str):
    """Comme `require`, avec au moins une des permissions."""
    def dep(user: User = Depends(current_user), db=Depends(get_db)) -> User:
        try:
            ok = any(policy.has(user, p) for p in perms)
        finally:
            db.commit()
        if not ok:
            raise HTTPException(status_code=403,
                                detail="Vous n'avez pas le droit d'accéder à cette page.")
        return user
    return dep
