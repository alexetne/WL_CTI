"""Mon compte : rôle, équipes, périmètres effectifs, dernières connexions, sessions."""
from datetime import timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app import policy
from app.audit import Actions
from app.config import Settings, get_settings
from app.db import get_db
from app.models import AuditLog, Role, Session, Team, User
from app.netutil import format_network
from app.security import session_handle
from app.services import users as users_svc
from app.timeutil import utcnow
from app.web.deps import COOKIE_NAME, client_ip, current_user, render
from app.web.entries import page_context

router = APIRouter()

LOGINS_SHOWN = 10


@router.get("/account")
def account(request: Request, user: User = Depends(current_user), db=Depends(get_db),
            settings: Settings = Depends(get_settings)):
    team_ids = policy.team_ids_of(user)
    teams = ([t for t in db.scalars(select(Team.name).where(Team.id.in_(team_ids))
                                    .order_by(Team.name))] if team_ids else [])
    current_id = request.state.session.id
    cutoff = utcnow() - timedelta(minutes=settings.session_idle_minutes)
    sessions = [{"handle": session_handle(s.id, settings), "created_at": s.created_at, "last_seen_at": s.last_seen_at,
                 "ip": s.ip or "", "current": s.id == current_id}
                for s in db.scalars(select(Session).where(
                    Session.user_id == user.id, Session.revoked.is_(False),
                    Session.last_seen_at >= cutoff).order_by(Session.last_seen_at.desc()))]
    logins = [{"ts": ts, "ip": ip or ""} for ts, ip in db.execute(
        select(AuditLog.ts, AuditLog.source_ip)
        .where(AuditLog.actor_id == user.id, AuditLog.action == Actions.AUTH_LOGIN)
        .order_by(AuditLog.ts.desc(), AuditLog.id.desc()).limit(LOGINS_SHOWN))]
    ctx = {**page_context(db, user, settings),
           "role": db.scalar(select(Role.name).where(Role.id == user.role_id)) or "",
           "teams": teams,
           "scopes": [format_network(n) for n in policy.effective_scopes(user)],
           "ttl_max": policy.effective_ttl_max(user),
           "permanent": policy.can_add_permanent(user),
           "logins": logins, "sessions": sessions}
    db.commit()
    return render(request, "account.html", ctx)


@router.post("/account/sessions/revoke")
def revoke_session(request: Request, handle: str = Form(""),
                   user: User = Depends(current_user), db=Depends(get_db),
                   settings: Settings = Depends(get_settings)):
    try:
        sid = users_svc.revoke_own_session(db, user, handle, client_ip(request, settings))
    except LookupError:
        db.refresh(user)  # le rollback du service l'a expiré ; le gabarit d'erreur le relit
        db.commit()
        raise HTTPException(status_code=404) from None
    resp = RedirectResponse("/account", status_code=303)
    if sid == request.state.session.id:  # session courante révoquée : retour à la connexion
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="lax",
                           secure=settings.cookie_secure)
    return resp
