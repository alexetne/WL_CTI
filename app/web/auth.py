"""Authentification web : connexion, déconnexion, mot de passe oublié, réinitialisation,
changement de mot de passe.

CSRF : /login, /forgot et /reset/{token} n'ont pas de session, donc pas de jeton à comparer.
Le « login CSRF » est limité par le cookie SameSite=Lax (aucun POST inter-site ne l'envoie ni
ne le pose en contexte tiers) et par le fait qu'aucune action n'y est liée à un compte
authentifié. Tout autre POST passe par `current_user`, qui exige le jeton de la session."""
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from app import mailer, policy
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.db import get_db
from app.models import Session, User
from app.security import (check_password_policy, consume_reset_token, create_reset_token,
                          hash_password, password_expired, set_password, verify_password)
from app.timeutil import utcnow
from app.web.deps import (COOKIE_NAME, GENERIC_LOGIN_ERROR, client_ip, current_user, rate_limiter,
                          render, sha256_hex)

router = APIRouter()

_DUMMY_HASH = hash_password("dummy-password-for-constant-time")
TOO_MANY = "Trop de tentatives. Réessayez dans quelques minutes."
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


@router.post("/login")
def login(request: Request, email: str = Form(""), password: str = Form(""),
          db=Depends(get_db), settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    if not rate_limiter.allow(f"login:{ip}"):
        return _too_many(request)
    email = email.strip().lower()
    user = db.query(User).filter_by(email=email).one_or_none() if email else None
    now = utcnow()

    # toujours un calcul argon2, même pour un e-mail inconnu : durée à peu près constante
    if user is None or not user.password_hash:
        verify_password(_DUMMY_HASH, password)
        password_ok = False
    else:
        password_ok = verify_password(user.password_hash, password)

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


@router.post("/forgot")
def forgot(request: Request, email: str = Form(""), db=Depends(get_db),
           settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    if not rate_limiter.allow(f"forgot:{ip}"):
        return _too_many(request)
    email = email.strip().lower()
    user = db.query(User).filter_by(email=email).one_or_none() if email else None
    if user is not None and policy.is_active(user):
        token = create_reset_token(db, user, settings)
        mailer.queue(db, [user.email], "password_reset", token=token)
        log_event(db, actor=user, action=Actions.AUTH_PASSWORD_RESET_REQUESTED,
                  target=user.email, ip=ip)
        db.commit()
    else:
        db.rollback()
    return render(request, "forgot.html", {"sent": True})


@router.get("/reset/{token}")
def reset_form(request: Request, token: str):
    return render(request, "reset.html", {"errors": []})


@router.post("/reset/{token}")
def reset(request: Request, token: str, new_password: str = Form(""),
          confirm_password: str = Form(""), db=Depends(get_db),
          settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    if not rate_limiter.allow(f"reset:{ip}"):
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
    errors = check_password_policy(db, user, new_password, settings)
    if errors:
        db.commit()  # le jeton est consommé : un nouveau lien est nécessaire
        return render(request, "reset.html",
                      {"errors": errors + ["Ce lien n'est plus utilisable : demandez-en un nouveau."],
                       "dead": True}, status_code=400)
    set_password(db, user, new_password, must_change=False, settings=settings)
    log_event(db, actor=user, action=Actions.AUTH_PASSWORD_RESET, target=user.email, ip=ip)
    db.commit()
    return _see_other("/login")


# ------------------------------------------------------ changement de mot de passe

@router.get("/account/password")
def password_form(request: Request, user: User = Depends(current_user),
                  settings: Settings = Depends(get_settings)):
    return render(request, "change_password.html", {"errors": [], "forced": _forced(user, settings)})


def _forced(user: User, settings: Settings) -> bool:
    return bool(user.must_change_password) or password_expired(user, settings)


@router.post("/account/password")
def password_change(request: Request, current_password: str = Form(""),
                    new_password: str = Form(""), confirm_password: str = Form(""),
                    user: User = Depends(current_user), db=Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    forced = _forced(user, settings)
    errors = []
    if not user.password_hash or not verify_password(user.password_hash, current_password):
        errors.append("Le mot de passe actuel est incorrect.")
    if new_password != confirm_password:
        errors.append("Les deux mots de passe ne correspondent pas.")
    if not errors:
        errors = check_password_policy(db, user, new_password, settings)
    if errors:
        db.rollback()
        return render(request, "change_password.html", {"errors": errors, "forced": forced},
                      status_code=400)
    set_password(db, user, new_password, must_change=False, settings=settings,
                 keep_session_id=request.state.session.id)
    log_event(db, actor=user, action=Actions.AUTH_PASSWORD_CHANGED, target=user.email,
              ip=client_ip(request, settings))
    db.commit()
    return _see_other("/")
