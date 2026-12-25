"""Authentification web : connexion, déconnexion, mot de passe oublié, réinitialisation,
changement de mot de passe.

CSRF : /login, /forgot et /reset/{token} n'ont pas de session, donc pas de jeton à comparer.
SameSite=Lax ne protège PAS un « login CSRF » (le cookie de session est posé par la réponse du
POST, pas envoyé avec lui). Ces trois POST sont donc protégés par `origin_guard` : refus (403)
si l'en-tête Origin n'est pas celui de APP_BASE_URL ou si Sec-Fetch-Site vaut « cross-site ».
Tout autre POST passe par `current_user`, qui exige le jeton de la session.

Verrou SQLite : sous BEGIN IMMEDIATE, toute lecture tient le verrou d'écriture. Aucun calcul
argon2 (verify/hash) ne doit donc s'exécuter dans une transaction : on lit, on libère
(commit), on calcule, puis on ouvre une courte transaction d'écriture (relecture à jour).

Limite par IP : elle repose sur `client_ip` ; derrière un reverse proxy, TRUSTED_PROXIES doit
être renseigné, sinon toutes les requêtes ont l'IP du proxy et partagent un seul compteur."""
import secrets
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from app import mailer, policy
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.db import get_db
from app.models import AppState, Session, User
from app.security import (consume_reset_token, create_reset_token, hash_password,
                          password_expired, password_policy_errors, recent_hashes,
                          set_password, verify_password)
from app.timeutil import utcnow
from app.web.deps import (COOKIE_NAME, GENERIC_LOGIN_ERROR, client_ip, current_user, ip_key,
                          origin_guard, rate_limiter, render, sha256_hex)

router = APIRouter()

_DUMMY_HASH = hash_password("dummy-password-for-constant-time")
TOO_MANY = "Trop de tentatives. Réessayez dans quelques minutes."
FORGOT_MIN_INTERVAL = timedelta(minutes=5)
RESET_INVALID = "Lien invalide ou expiré. Demandez un nouveau lien."


def _too_many(request: Request):
    return render(request, "error.html", {"status": 429, "message": TOO_MANY}, status_code=429)


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


# ------------------------------------------------------------------ accueil

@router.get("/")
def index(request: Request, user: User = Depends(current_user)):
    # page provisoire, remplacée par la tâche 12
    return render(request, "index.html")


# ------------------------------------------------------------------- connexion

@router.get("/login")
def login_form(request: Request):
    return render(request, "login.html", {"email": ""})


@router.post("/login", dependencies=[Depends(origin_guard)])
def login(request: Request, email: str = Form(""), password: str = Form(""),
          db=Depends(get_db), settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    # essai réservé avant argon2 (une rafale ne peut pas dépasser la limite) puis rendu en cas
    # de succès : seuls les ÉCHECS comptent, des connexions réussies derrière un NAT ne
    # bloquent personne
    bucket = f"login:{ip_key(ip)}"
    if not rate_limiter.try_acquire(bucket):
        return _too_many(request)
    email = email.strip().lower()

    # 1) lecture courte, verrou libéré avant argon2
    user = db.query(User).filter_by(email=email).one_or_none() if email else None
    user_id = user.id if user is not None else None
    pw_hash = user.password_hash if user is not None else None
    db.commit()

    # toujours un calcul argon2, même pour un e-mail inconnu : durée à peu près constante
    if not pw_hash:
        verify_password(_DUMMY_HASH, password)
        password_ok = False
    else:
        password_ok = verify_password(pw_hash, password)

    # 2) courte transaction d'écriture : état relu à jour (verrouillage, suspension...)
    user = db.get(User, user_id, populate_existing=True) if user_id is not None else None
    now = utcnow()
    reason = None
    if user is None:
        reason = "unknown_email"
    elif user.locked_until is not None and user.locked_until > now:
        reason = "locked"
    elif not policy.is_active(user):
        reason = f"inactive:{user.state}"
    elif not password_ok:
        reason = "bad_password"

    if reason is not None:
        details = {"reason": reason}
        if user is None:
            details["email"] = email[:254]
        log_event(db, actor=user, action=Actions.AUTH_LOGIN_FAILED,
                  target=user.email if user else "", ip=ip, details=details)
        if reason == "bad_password":
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= settings.login_max_failures:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
                log_event(db, actor=user, action=Actions.AUTH_LOCKED, target=user.email, ip=ip,
                          details={"locked_until": user.locked_until.isoformat(timespec="seconds")})
        db.commit()
        return render(request, "login.html",
                      {"email": email, "error": GENERIC_LOGIN_ERROR}, status_code=401)

    # nouvelle session à chaque connexion (pas de fixation) ; l'ancienne est révoquée
    old = request.cookies.get(COOKIE_NAME)
    if old:
        prev = db.get(Session, sha256_hex(old))
        if prev is not None:
            prev.revoked = True
    token = secrets.token_urlsafe(32)
    db.add(Session(id=sha256_hex(token), user_id=user.id, created_at=now, last_seen_at=now,
                   ip=ip, csrf_token=secrets.token_urlsafe(32), revoked=False))
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    log_event(db, actor=user, action=Actions.AUTH_LOGIN, target=user.email, ip=ip)
    db.commit()
    rate_limiter.refund(bucket)
    resp = _see_other("/")
    resp.set_cookie(COOKIE_NAME, token, httponly=True, samesite="lax",
                    secure=settings.cookie_secure, path="/")
    return resp


@router.post("/logout")
def logout(request: Request, user: User = Depends(current_user), db=Depends(get_db),
           settings: Settings = Depends(get_settings)):
    sess = request.state.session
    sess.revoked = True
    log_event(db, actor=user, action=Actions.AUTH_LOGOUT, target=user.email,
              ip=client_ip(request, settings))
    db.commit()
    resp = _see_other("/login")
    resp.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="lax",
                       secure=settings.cookie_secure)
    return resp


# ------------------------------------------------------------ mot de passe oublié

@router.get("/forgot")
def forgot_form(request: Request):
    return render(request, "forgot.html", {"sent": False})


@router.post("/forgot", dependencies=[Depends(origin_guard)])
def forgot(request: Request, email: str = Form(""), db=Depends(get_db),
           settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    if not rate_limiter.allow(f"forgot:{ip_key(ip)}"):
        return _too_many(request)
    email = email.strip().lower()
    user = db.query(User).filter_by(email=email).one_or_none() if email else None
    known = user is not None
    details = {"known": known}
    if known and policy.is_active(user):
        now = utcnow()
        state = db.get(AppState, f"reset_mail:{user.id}")
        last = None
        if state is not None and state.value:
            try:
                last = datetime.fromisoformat(state.value)
            except ValueError:
                last = None
        if last is not None and now - last < FORGOT_MIN_INTERVAL:
            details["throttled"] = True  # au plus un mail par compte et par 5 minutes
        else:
            token = create_reset_token(db, user, settings)
            mailer.queue(db, [user.email], "password_reset", token=token)
            if state is None:
                db.add(AppState(key=f"reset_mail:{user.id}", value=now.isoformat()))
            else:
                state.value = now.isoformat()
            details["sent"] = True
    log_event(db, actor=user, action=Actions.AUTH_PASSWORD_RESET_REQUESTED,
              target=user.email if known else email[:254], ip=ip, details=details)
    db.commit()
    return render(request, "forgot.html", {"sent": True})


@router.get("/reset/{token}")
def reset_form(request: Request, token: str):
    return render(request, "reset.html", {"errors": []})


@router.post("/reset/{token}", dependencies=[Depends(origin_guard)])
def reset(request: Request, token: str, new_password: str = Form(""),
          confirm_password: str = Form(""), db=Depends(get_db),
          settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    if not rate_limiter.allow(f"reset:{ip_key(ip)}"):
        return _too_many(request)
    if new_password != confirm_password:
        return render(request, "reset.html",
                      {"errors": ["Les deux mots de passe ne correspondent pas."]},
                      status_code=400)
    user = consume_reset_token(db, token)
    if user is None or not policy.is_active(user):
        db.commit()  # un jeton consommé le reste, même pour un compte inactif
        return render(request, "reset.html", {"errors": [RESET_INVALID], "dead": True},
                      status_code=400)
    user_id, email = user.id, user.email
    hashes = recent_hashes(db, user, settings)
    db.commit()  # enregistre la consommation du jeton et libère le verrou avant argon2
    errors = password_policy_errors(email, new_password, hashes, settings)
    if errors:
        return render(request, "reset.html",
                      {"errors": errors + ["Ce lien n'est plus utilisable : demandez-en un nouveau."],
                       "dead": True}, status_code=400)
    new_hash = hash_password(new_password)
    user = db.get(User, user_id, populate_existing=True)
    if user is None or not policy.is_active(user):
        db.commit()
        return render(request, "reset.html", {"errors": [RESET_INVALID], "dead": True},
                      status_code=400)
    set_password(db, user, new_password, must_change=False, settings=settings, new_hash=new_hash)
    user.failed_logins = 0
    user.locked_until = None
    log_event(db, actor=user, action=Actions.AUTH_PASSWORD_RESET, target=user.email, ip=ip)
    db.commit()
    return _see_other("/login")


# ------------------------------------------------------ changement de mot de passe

def _forced(user: User, settings: Settings) -> bool:
    return bool(user.must_change_password) or password_expired(user, settings)


@router.get("/account/password")
def password_form(request: Request, user: User = Depends(current_user),
                  settings: Settings = Depends(get_settings)):
    return render(request, "change_password.html", {"errors": [], "forced": _forced(user, settings)})


@router.post("/account/password")
def password_change(request: Request, current_password: str = Form(""),
                    new_password: str = Form(""), confirm_password: str = Form(""),
                    user: User = Depends(current_user), db=Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    forced = _forced(user, settings)
    user_id, email, pw_hash = user.id, user.email, user.password_hash
    hashes = recent_hashes(db, user, settings)
    db.commit()  # plus aucune transaction ouverte pendant les calculs argon2
    errors = []
    if not pw_hash or not verify_password(pw_hash, current_password):
        errors.append("Le mot de passe actuel est incorrect.")
    if new_password != confirm_password:
        errors.append("Les deux mots de passe ne correspondent pas.")
    if not errors:
        errors = password_policy_errors(email, new_password, hashes, settings)
    if errors:
        return render(request, "change_password.html", {"errors": errors, "forced": forced},
                      status_code=400)
    new_hash = hash_password(new_password)
    user = db.get(User, user_id, populate_existing=True)
    set_password(db, user, new_password, must_change=False, settings=settings,
                 keep_session_id=request.state.session.id, new_hash=new_hash)
    log_event(db, actor=user, action=Actions.AUTH_PASSWORD_CHANGED, target=user.email,
              ip=client_ip(request, settings))
    db.commit()
    return _see_other("/")
