"""Administration : utilisateurs, équipes et périmètres, rôles et permissions, comptes à revoir.

Règles de ce module (comme app/web/entries.py) :
- Toute mutation passe par `app.services.users`, qui applique RBAC/ABAC, hiérarchie, règle du
  dernier admin et audit. Les routes ne modifient jamais d'objet ORM elles-mêmes.
- `policy.AccessDenied` du service -> 403 ; `ValueError` -> message en français, page ou
  fragment rendu en 200 ; `OSError` (dont une PermissionError système) -> journalisé, message
  générique. Le bloc `try` n'entoure que l'appel du service.
- Verrou SQLite (BEGIN IMMEDIATE) : lecture, dicts simples, `commit()`, puis rendu.
- Les mots de passe temporaires n'apparaissent que dans la réponse au POST (Cache-Control:
  no-store) : jamais dans une URL, l'audit, un mail, la session ou les journaux.
"""
import logging
from collections import defaultdict
from collections.abc import Callable
from datetime import date, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import select

from app import policy
from app.config import Settings, get_settings
from app.db import get_db
from app.models import Role, RolePermission, Scope, Session, Team, TeamMember, User
from app.security import session_handle, temp_password_with_hash
from app.services import users as svc
from app.timeutil import end_of_day_local, to_local, utcnow
from app.web.deps import client_ip, is_htmx, render, require, require_any
from app.web.entries import page_context

router = APIRouter()
logger = logging.getLogger("app.web.admin")

STATE_LABELS = {"active": "Actif", "suspended": "Suspendu", "disabled": "Désactivé"}

PERMISSION_LABELS = {
    "entry.read": "Voir les entrées",
    "entry.add": "Ajouter des entrées",
    "entry.add_permanent": "Ajouter des entrées permanentes",
    "entry.manage_own": "Gérer ses entrées",
    "entry.manage_team": "Gérer les entrées de ses équipes",
    "entry.manage_all": "Gérer toutes les entrées",
    "review.entries": "Revoir les entrées",
    "review.users": "Revoir les comptes (ses équipes)",
    "log.read_own": "Lire son journal",
    "log.read_team": "Lire le journal de ses équipes",
    "log.read_all": "Lire tout le journal",
    "log.export": "Exporter le journal",
    "user.manage": "Gérer les utilisateurs",
    "team.manage": "Gérer les équipes et périmètres",
    "role.manage": "Gérer les rôles",
    "system.status": "Voir l'état du système",
    "system.force_overwrite": "Forcer l'écrasement du fichier",
}


# ------------------------------------------------------------------ utilitaires

def _call(db, actor: User, call: Callable[[], object]) -> tuple[object, str]:
    """Appelle un service : (résultat, "") ou (None, message) ; AccessDenied -> 403."""
    try:
        result = call()
    except policy.AccessDenied as exc:
        db.refresh(actor)  # le rollback du service l'a expiré ; la page d'erreur le relit
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        return None, str(exc)
    except OSError:
        logger.exception("administration : erreur système")
        db.rollback()
        return None, "Erreur système : l'opération n'a pas pu aboutir."
    return result, ""


def _get(db, model, obj_id: int):
    obj = db.get(model, obj_id)
    if obj is None:
        db.commit()
        raise HTTPException(status_code=404)
    return obj


def _opt_int(raw: str, label: str) -> int | None:
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{label} : nombre entier attendu.") from None


def _tri(raw: str) -> bool | None:
    """Champ à trois états : "" (hérité / non défini), "1" (oui), "0" (non)."""
    return {"1": True, "0": False}.get((raw or "").strip())


def _tri_str(value: bool | None) -> str:
    return "" if value is None else ("1" if value else "0")


def _date_str(value) -> str:
    return to_local(value).date().isoformat() if value else ""


def _parse_date(raw: str):
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return end_of_day_local(date.fromisoformat(raw))
    except ValueError:
        raise ValueError("Date invalide.") from None


def _role_names(db) -> dict[int, str]:
    return dict(db.execute(select(Role.id, Role.name)).all())


def _assignable_roles(db, actor: User) -> list[dict]:
    return [{"id": r.id, "name": r.name}
            for r in db.scalars(select(Role).order_by(Role.name))
            if policy.can_assign_role(actor, r.id)]


def _all_teams(db) -> list[dict]:
    return [{"id": i, "name": n}
            for i, n in db.execute(select(Team.id, Team.name).order_by(Team.name))]


def _teams_by_user(db, user_ids) -> dict[int, list[str]]:
    out: dict[int, list[str]] = defaultdict(list)
    if not user_ids:
        return out
    for uid, name in db.execute(
            select(TeamMember.user_id, Team.name).join(Team, Team.id == TeamMember.team_id)
            .where(TeamMember.user_id.in_(list(user_ids))).order_by(Team.name)):
        out[uid].append(name)
    return out


def _page(request: Request, db, actor: User, settings: Settings, template: str, ctx: dict,
          no_store: bool = False):
    ctx = {**page_context(db, actor, settings), **ctx}
    db.commit()
    resp = render(request, template, ctx)
    if no_store:
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------ utilisateurs

def _users_context(db, actor: User, state: str, form: dict | None = None, message: str = "",
                   created: dict | None = None) -> dict:
    stmt = select(User).order_by(User.email)
    if state in STATE_LABELS:
        stmt = stmt.where(User.state == state)
    users = list(db.scalars(stmt))
    roles = _role_names(db)
    teams = _teams_by_user(db, {u.id for u in users})
    now = utcnow()
    rows = [{"id": u.id, "email": u.email, "name": u.name, "role": roles.get(u.role_id, "?"),
             "teams": teams.get(u.id, []), "state": u.state,
             "state_label": STATE_LABELS.get(u.state, u.state),
             "reason": u.suspension_reason or "",
             "locked": u.locked_until is not None and u.locked_until > now,
             "last_login_at": u.last_login_at, "valid_until": u.valid_until}
            for u in users]
    return {"rows": rows, "state": state if state in STATE_LABELS else "",
            "states": STATE_LABELS, "roles": _assignable_roles(db, actor),
            "teams": _all_teams(db), "form": form or {}, "message": message,
            "created": created}


@router.get("/admin/users")
def users_list(request: Request, state: str = "", user: User = Depends(require("user.manage")),
               db=Depends(get_db), settings: Settings = Depends(get_settings)):
    return _page(request, db, user, settings, "admin_users.html",
                 _users_context(db, user, state))


@router.post("/admin/users")
def users_create(request: Request, email: str = Form(""), name: str = Form(""),
                 role_id: str = Form(""), team_ids: list[str] = Form(default=[]),
                 valid_until: str = Form(""), ttl_max_days: str = Form(""),
                 can_permanent: str = Form(""), user: User = Depends(require("user.manage")),
                 db=Depends(get_db), settings: Settings = Depends(get_settings)):
    form = {"email": email, "name": name, "role_id": role_id, "team_ids": team_ids,
            "valid_until": valid_until, "ttl_max_days": ttl_max_days,
            "can_permanent": can_permanent}
    created, result = None, None
    try:
        rid = _opt_int(role_id, "Rôle")
        if rid is None:
            raise ValueError("Choisissez un rôle.")
        fields = {"role_id": rid,
                  "team_ids": [_opt_int(t, "Équipe") for t in team_ids if t.strip()],
                  "valid_until": _parse_date(valid_until),
                  "ttl_max_days": _opt_int(ttl_max_days, "TTL maximum"),
                  "can_permanent": _tri(can_permanent)}
    except ValueError as exc:
        message = str(exc)
    else:
        ip = client_ip(request, settings)
        temp = temp_password_with_hash()  # argon2 hors transaction
        result, message = _call(db, user, lambda: svc.create_user(
            db, user, email=email, name=name, ip=ip, settings=settings, temp=temp, **fields))
    if result is not None:
        new, temp = result  # mail « compte créé » mis en file par le service (sans mot de passe)
        created = {"id": new.id, "email": new.email, "temp_password": temp}
        form = {}
    return _page(request, db, user, settings, "admin_users.html",
                 _users_context(db, user, "", form, message, created), no_store=True)


def _user_context(db, actor: User, target: User, settings: Settings, message: str = "",
                  ok: str = "", temp_password: str | None = None) -> dict:
    roles = _role_names(db)
    member_ids = set(db.scalars(select(TeamMember.team_id)
                                .where(TeamMember.user_id == target.id)))
    teams = _all_teams(db)
    cutoff = utcnow() - timedelta(minutes=settings.session_idle_minutes)
    sessions = [{"handle": session_handle(s.id, settings), "created_at": s.created_at,
                 "last_seen_at": s.last_seen_at, "ip": s.ip or ""}
                for s in db.scalars(select(Session).where(
                    Session.user_id == target.id, Session.revoked.is_(False),
                    Session.last_seen_at >= cutoff).order_by(Session.last_seen_at.desc()))]
    scopes = [{"id": s.id, "cidr": s.cidr}
              for s in db.scalars(select(Scope).where(Scope.user_id == target.id)
                                  .order_by(Scope.cidr))]
    reviewer = (db.scalar(select(User.email).where(User.id == target.last_reviewed_by_id))
                if target.last_reviewed_by_id else "")
    now = utcnow()
    return {
        "t": {"id": target.id, "email": target.email, "name": target.name,
              "role_id": target.role_id, "role": roles.get(target.role_id, "?"),
              "state": target.state, "state_label": STATE_LABELS.get(target.state, target.state),
              "reason": target.suspension_reason or "",
              "valid_until": _date_str(target.valid_until),
              "ttl_max_days": "" if target.ttl_max_days is None else str(target.ttl_max_days),
              "can_permanent": _tri_str(target.can_permanent),
              "must_change_password": bool(target.must_change_password),
              "failed_logins": target.failed_logins or 0,
              "locked": target.locked_until is not None and target.locked_until > now,
              "locked_until": target.locked_until, "last_login_at": target.last_login_at,
              "created_at": target.created_at, "next_review_at": target.next_review_at,
              "last_reviewed_at": target.last_reviewed_at, "reviewer": reviewer or ""},
        "member_teams": [t for t in teams if t["id"] in member_ids],
        "other_teams": [t for t in teams if t["id"] not in member_ids],
        "scopes": scopes, "sessions": sessions,
        "roles": _assignable_roles(db, actor),
        "can_admin": policy.can_administer_user(actor, target),
        "can_reactivate": policy.can_reactivate_user(actor, target),
        "can_teams": policy.has(actor, "team.manage"),
        "message": message, "ok": ok, "temp_password": temp_password,
    }


def _user_page(request, db, actor, target, settings, message="", ok="", temp_password=None):
    ctx = _user_context(db, actor, target, settings, message, ok, temp_password)
    return _page(request, db, actor, settings, "admin_user.html", ctx,
                 no_store=temp_password is not None)


def _user_action(request: Request, user_id: int, actor: User, db, settings: Settings,
                 call: Callable[[User], object], ok: str):
    target = _get(db, User, user_id)
    _, message = _call(db, actor, lambda: call(target))
    return _user_page(request, db, actor, target, settings, message, "" if message else ok)


@router.get("/admin/users/{user_id}")
def user_detail(request: Request, user_id: int, user: User = Depends(require("user.manage")),
                db=Depends(get_db), settings: Settings = Depends(get_settings)):
    return _user_page(request, db, user, _get(db, User, user_id), settings)


@router.post("/admin/users/{user_id}/update")
def user_update(request: Request, user_id: int, name: str = Form(""),
                valid_until: str = Form(""), ttl_max_days: str = Form(""),
                can_permanent: str = Form(""), user: User = Depends(require("user.manage")),
                db=Depends(get_db), settings: Settings = Depends(get_settings)):
    target = _get(db, User, user_id)
    try:
        fields = {"name": name, "ttl_max_days": _opt_int(ttl_max_days, "TTL maximum"),
                  "can_permanent": _tri(can_permanent)}
        # la date affichée est arrondie au jour : on ne la renvoie que si elle a changé
        if valid_until.strip() != _date_str(target.valid_until):
            fields["valid_until"] = _parse_date(valid_until)
    except ValueError as exc:
        return _user_page(request, db, user, target, settings, str(exc))
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.update_user(db, user, target, ip=ip, **fields))
    return _user_page(request, db, user, target, settings, message,
                      "" if message else "Attributs enregistrés.")


@router.post("/admin/users/{user_id}/role")
def user_role(request: Request, user_id: int, role_id: str = Form(""),
              user: User = Depends(require("user.manage")), db=Depends(get_db),
              settings: Settings = Depends(get_settings)):
    try:
        rid = _opt_int(role_id, "Rôle") or 0
    except ValueError:
        rid = 0  # « Rôle inconnu » renvoyé par le service
    ip = client_ip(request, settings)
    return _user_action(request, user_id, user, db, settings,
                        lambda t: svc.set_role(db, user, t, rid, ip=ip), "Rôle modifié.")


@router.post("/admin/users/{user_id}/suspend")
def user_suspend(request: Request, user_id: int, reason: str = Form(""),
                 user: User = Depends(require("user.manage")), db=Depends(get_db),
                 settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _user_action(request, user_id, user, db, settings,
                        lambda t: svc.suspend(db, user, t, reason or "manuel", ip=ip),
                        "Compte suspendu, sessions révoquées.")


@router.post("/admin/users/{user_id}/reactivate")
def user_reactivate(request: Request, user_id: int, valid_until: str = Form(""),
                    user: User = Depends(require("user.manage")), db=Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    target = _get(db, User, user_id)
    try:
        new_until = _parse_date(valid_until)
    except ValueError as exc:
        return _user_page(request, db, user, target, settings, str(exc))
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.reactivate(
        db, user, target, ip=ip, settings=settings, valid_until=new_until))
    return _user_page(request, db, user, target, settings, message,
                      "" if message else "Compte réactivé.")


@router.post("/admin/users/{user_id}/disable")
def user_disable(request: Request, user_id: int, user: User = Depends(require("user.manage")),
                 db=Depends(get_db), settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _user_action(request, user_id, user, db, settings,
                        lambda t: svc.disable(db, user, t, ip=ip),
                        "Compte désactivé, sessions révoquées.")


@router.post("/admin/users/{user_id}/unlock")
def user_unlock(request: Request, user_id: int, user: User = Depends(require("user.manage")),
                db=Depends(get_db), settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _user_action(request, user_id, user, db, settings,
                        lambda t: svc.unlock(db, user, t, ip=ip), "Compte déverrouillé.")


@router.post("/admin/users/{user_id}/reset-password")
def user_reset_password(request: Request, user_id: int,
                        user: User = Depends(require("user.manage")), db=Depends(get_db),
                        settings: Settings = Depends(get_settings)):
    pair = temp_password_with_hash()  # argon2 avant toute transaction
    target = _get(db, User, user_id)
    ip = client_ip(request, settings)
    temp, message = _call(db, user, lambda: svc.admin_reset_password(
        db, user, target, ip=ip, settings=settings, temp=pair))
    return _user_page(request, db, user, target, settings, message,
                      "" if message else "Mot de passe réinitialisé, sessions révoquées.",
                      temp_password=temp if not message else None)


@router.post("/admin/users/{user_id}/revoke-sessions")
def user_revoke_sessions(request: Request, user_id: int,
                         user: User = Depends(require("user.manage")), db=Depends(get_db),
                         settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _user_action(request, user_id, user, db, settings,
                        lambda t: svc.revoke_sessions(db, user, t, ip=ip),
                        "Sessions révoquées.")


# équipes et périmètres personnels depuis la fiche (le service exige team.manage)

@router.post("/admin/users/{user_id}/teams")
def user_add_team(request: Request, user_id: int, team_id: str = Form(""),
                  user: User = Depends(require("user.manage")), db=Depends(get_db),
                  settings: Settings = Depends(get_settings)):
    target = _get(db, User, user_id)
    tid = int(team_id) if team_id.strip().isdigit() else 0
    team = db.get(Team, tid)
    if team is None:
        return _user_page(request, db, user, target, settings, "Choisissez une équipe.")
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.add_member(db, user, team, target, ip=ip))
    return _user_page(request, db, user, target, settings, message,
                      "" if message else "Ajouté à l'équipe.")


@router.post("/admin/users/{user_id}/teams/{team_id}/remove")
def user_remove_team(request: Request, user_id: int, team_id: int,
                     user: User = Depends(require("user.manage")), db=Depends(get_db),
                     settings: Settings = Depends(get_settings)):
    target = _get(db, User, user_id)
    team = _get(db, Team, team_id)
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.remove_member(db, user, team, target, ip=ip))
    return _user_page(request, db, user, target, settings, message,
                      "" if message else "Retiré de l'équipe.")


@router.post("/admin/users/{user_id}/scopes")
def user_add_scope(request: Request, user_id: int, cidr: str = Form(""),
                   user: User = Depends(require("user.manage")), db=Depends(get_db),
                   settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _user_action(request, user_id, user, db, settings,
                        lambda t: svc.add_scope(db, user, cidr=cidr, user_id=t.id, ip=ip),
                        "Périmètre ajouté.")


@router.post("/admin/users/{user_id}/scopes/{scope_id}/remove")
def user_remove_scope(request: Request, user_id: int, scope_id: int,
                      user: User = Depends(require("user.manage")), db=Depends(get_db),
                      settings: Settings = Depends(get_settings)):
    target = _get(db, User, user_id)
    scope = _get(db, Scope, scope_id)
    if scope.user_id != target.id:
        db.commit()
        raise HTTPException(status_code=404)
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.remove_scope(db, user, scope, ip=ip))
    return _user_page(request, db, user, target, settings, message,
                      "" if message else "Périmètre retiré.")


# ------------------------------------------------------------------- équipes

def _teams_context(db, form: dict | None = None, message: str = "", ok: str = "") -> dict:
    teams = list(db.scalars(select(Team).order_by(Team.name)))
    members: dict[int, list[dict]] = defaultdict(list)
    for tid, uid, email, state in db.execute(
            select(TeamMember.team_id, User.id, User.email, User.state)
            .join(User, User.id == TeamMember.user_id).order_by(User.email)):
        members[tid].append({"id": uid, "email": email,
                             "state_label": STATE_LABELS.get(state, state),
                             "active": state == "active"})
    scopes: dict[int, list[dict]] = defaultdict(list)
    for s in db.scalars(select(Scope).where(Scope.team_id.is_not(None)).order_by(Scope.cidr)):
        scopes[s.team_id].append({"id": s.id, "cidr": s.cidr})
    rows = [{"id": t.id, "name": t.name,
             "ttl_max_days": "" if t.ttl_max_days is None else str(t.ttl_max_days),
             "can_permanent": _tri_str(t.can_permanent),
             "members": members.get(t.id, []), "scopes": scopes.get(t.id, [])}
            for t in teams]
    return {"teams": rows, "form": form or {}, "message": message, "ok": ok}


def _teams_page(request, db, actor, settings, message="", ok="", form=None):
    return _page(request, db, actor, settings, "admin_teams.html",
                 _teams_context(db, form, message, "" if message else ok))


@router.get("/admin/teams")
def teams_list(request: Request, user: User = Depends(require("team.manage")),
               db=Depends(get_db), settings: Settings = Depends(get_settings)):
    return _teams_page(request, db, user, settings)


@router.post("/admin/teams")
def teams_create(request: Request, name: str = Form(""), ttl_max_days: str = Form(""),
                 can_permanent: str = Form(""), user: User = Depends(require("team.manage")),
                 db=Depends(get_db), settings: Settings = Depends(get_settings)):
    form = {"name": name, "ttl_max_days": ttl_max_days, "can_permanent": can_permanent}
    try:
        ttl = _opt_int(ttl_max_days, "TTL maximum")
    except ValueError as exc:
        return _teams_page(request, db, user, settings, str(exc), form=form)
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.create_team(
        db, user, name=name, ttl_max_days=ttl, can_permanent=_tri(can_permanent), ip=ip))
    return _teams_page(request, db, user, settings, message, f"Équipe {name.strip()} créée.",
                       form=form if message else None)


@router.post("/admin/teams/{team_id}/update")
def teams_update(request: Request, team_id: int, name: str = Form(""),
                 ttl_max_days: str = Form(""), can_permanent: str = Form(""),
                 user: User = Depends(require("team.manage")), db=Depends(get_db),
                 settings: Settings = Depends(get_settings)):
    team = _get(db, Team, team_id)
    try:
        ttl = _opt_int(ttl_max_days, "TTL maximum")
    except ValueError as exc:
        return _teams_page(request, db, user, settings, str(exc))
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.update_team(
        db, user, team, name=name, ttl_max_days=ttl, can_permanent=_tri(can_permanent), ip=ip))
    return _teams_page(request, db, user, settings, message, "Équipe enregistrée.")


@router.post("/admin/teams/{team_id}/members")
def teams_add_member(request: Request, team_id: int, email: str = Form(""),
                     user: User = Depends(require("team.manage")), db=Depends(get_db),
                     settings: Settings = Depends(get_settings)):
    team = _get(db, Team, team_id)
    member = db.scalar(select(User).where(User.email == email.strip().lower()))
    if member is None:
        return _teams_page(request, db, user, settings,
                           f"Aucun compte pour l'adresse {email.strip()}.")
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.add_member(db, user, team, member, ip=ip))
    return _teams_page(request, db, user, settings, message, "Membre ajouté.")


@router.post("/admin/teams/{team_id}/members/{user_id}/remove")
def teams_remove_member(request: Request, team_id: int, user_id: int,
                        user: User = Depends(require("team.manage")), db=Depends(get_db),
                        settings: Settings = Depends(get_settings)):
    team = _get(db, Team, team_id)
    member = _get(db, User, user_id)
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.remove_member(db, user, team, member, ip=ip))
    return _teams_page(request, db, user, settings, message, "Membre retiré.")


@router.post("/admin/teams/{team_id}/scopes")
def teams_add_scope(request: Request, team_id: int, cidr: str = Form(""),
                    user: User = Depends(require("team.manage")), db=Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    team = _get(db, Team, team_id)
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.add_scope(db, user, cidr=cidr, team_id=team.id,
                                                       ip=ip))
    return _teams_page(request, db, user, settings, message, "Périmètre ajouté.")


@router.post("/admin/teams/{team_id}/scopes/{scope_id}/remove")
def teams_remove_scope(request: Request, team_id: int, scope_id: int,
                       user: User = Depends(require("team.manage")), db=Depends(get_db),
                       settings: Settings = Depends(get_settings)):
    scope = _get(db, Scope, scope_id)
    if scope.team_id != team_id:
        db.commit()
        raise HTTPException(status_code=404)
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.remove_scope(db, user, scope, ip=ip))
    return _teams_page(request, db, user, settings, message, "Périmètre retiré.")


# --------------------------------------------------------------------- rôles

def _roles_context(db, actor: User, message: str = "", ok: str = "",
                   form: dict | None = None) -> dict:
    roles = list(db.scalars(select(Role).order_by(Role.id)))
    perms: dict[int, set[str]] = defaultdict(set)
    for rid, p in db.execute(select(RolePermission.role_id, RolePermission.permission)):
        perms[rid].add(p)
    cols = [{"id": r.id, "name": r.name, "locked": bool(r.locked), "perms": perms[r.id],
             "editable": not r.locked and policy.can_define_role(actor, r, perms[r.id])}
            for r in roles]
    rows = [{"perm": p, "label": PERMISSION_LABELS.get(p, p)} for p in policy.PERMISSIONS]
    return {"cols": cols, "rows": rows, "mine": policy.permissions_of(actor),
            "message": message, "ok": "" if message else ok,
            "form": form or {"name": "", "perms": []}}


def _roles_page(request, db, actor, settings, message="", ok="", form=None):
    return _page(request, db, actor, settings, "admin_roles.html",
                 _roles_context(db, actor, message, ok, form))


@router.get("/admin/roles")
def roles_list(request: Request, user: User = Depends(require("role.manage")),
               db=Depends(get_db), settings: Settings = Depends(get_settings)):
    return _roles_page(request, db, user, settings)


@router.post("/admin/roles")
def roles_create(request: Request, name: str = Form(""), perms: list[str] = Form(default=[]),
                 user: User = Depends(require("role.manage")), db=Depends(get_db),
                 settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.create_role(db, user, name, perms, ip=ip))
    return _roles_page(request, db, user, settings, message, f"Rôle {name.strip()} créé.",
                       form={"name": name, "perms": perms} if message else None)


@router.post("/admin/roles/{role_id}")
def roles_update(request: Request, role_id: int, perms: list[str] = Form(default=[]),
                 user: User = Depends(require("role.manage")), db=Depends(get_db),
                 settings: Settings = Depends(get_settings)):
    role = _get(db, Role, role_id)
    name = role.name
    ip = client_ip(request, settings)
    _, message = _call(db, user, lambda: svc.update_role(db, user, role, perms=perms, ip=ip))
    return _roles_page(request, db, user, settings, message, f"Rôle {name} enregistré.")


# --------------------------------------------------------- comptes à revoir

REVIEWERS = ("review.users", "user.manage")


def _review_rows(db, actor: User) -> list[dict]:
    """Comptes actifs dont la revue est due et que `actor` peut revoir (policy.can_review_user).

    Même critère que `services.users.users_review_due`, sans le calcul des relecteurs de
    chaque compte (inutile ici et coûteux)."""
    stmt = select(User).where(User.state == "active", User.next_review_at.is_not(None),
                              User.next_review_at <= utcnow())
    users = [u for u in db.scalars(stmt.order_by(User.next_review_at, User.id))
             if policy.can_review_user(actor, u)]
    roles = _role_names(db)
    teams = _teams_by_user(db, {u.id for u in users})
    return [{"id": u.id, "email": u.email, "name": u.name, "role": roles.get(u.role_id, "?"),
             "teams": teams.get(u.id, []), "next_review_at": u.next_review_at,
             "last_login_at": u.last_login_at, "msg": "", "msg_kind": "", "done": False}
            for u in users]


@router.get("/admin/user-reviews")
def reviews_list(request: Request, user: User = Depends(require_any(*REVIEWERS)),
                 db=Depends(get_db), settings: Settings = Depends(get_settings)):
    return _page(request, db, user, settings, "admin_user_reviews.html",
                 {"rows": _review_rows(db, user), "flash_msg": "", "flash_kind": ""})


def _review(request: Request, user_id: int, actor: User, db, settings: Settings, keep: bool):
    target = _get(db, User, user_id)
    ip = client_ip(request, settings)
    _, message = _call(db, actor, lambda: svc.review_user(db, actor, target, keep=keep, ip=ip,
                                                          settings=settings))
    if message:
        text, kind = message, "error"
    elif keep:
        text = f"Compte confirmé, prochaine revue le {to_local(target.next_review_at):%d/%m/%Y}."
        kind = "ok"
    else:
        text, kind = "Compte suspendu, sessions révoquées.", "ok"
    if is_htmx(request):
        row = {"id": target.id, "email": target.email, "name": target.name,
               "role": _role_names(db).get(target.role_id, "?"),
               "teams": _teams_by_user(db, {target.id}).get(target.id, []),
               "next_review_at": target.next_review_at, "last_login_at": target.last_login_at,
               "msg": text, "msg_kind": kind, "done": not message}
        db.commit()
        return render(request, "partials/_review_row.html", {"r": row})
    return _page(request, db, actor, settings, "admin_user_reviews.html",
                 {"rows": _review_rows(db, actor), "flash_msg": f"{target.email} : {text}",
                  "flash_kind": kind})


@router.post("/admin/user-reviews/{user_id}/confirm")
def reviews_confirm(request: Request, user_id: int,
                    user: User = Depends(require_any(*REVIEWERS)), db=Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    return _review(request, user_id, user, db, settings, keep=True)


@router.post("/admin/user-reviews/{user_id}/suspend")
def reviews_suspend(request: Request, user_id: int,
                    user: User = Depends(require_any(*REVIEWERS)), db=Depends(get_db),
                    settings: Settings = Depends(get_settings)):
    return _review(request, user_id, user, db, settings, keep=False)
