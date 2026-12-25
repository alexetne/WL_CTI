"""Service des comptes, équipes, rôles et cycle de vie (suspensions, revues, démarrage)."""
import logging
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import netutil, policy, security
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.models import (Role, RolePermission, Scope, Session, Team, TeamMember,
                        User)
from app.timeutil import utcnow

logger = logging.getLogger("app.users")

_USER_FIELDS = ("name", "valid_until", "ttl_max_days", "can_permanent")
_TEAM_FIELDS = ("name", "ttl_max_days", "can_permanent")


# ---------------------------------------------------------------- utilitaires

def _require(actor: User, perm: str, what: str) -> None:
    if not policy.has(actor, perm):
        raise PermissionError(f"Vous n'avez pas le droit de {what}.")


def _val(v):
    return v.isoformat() if isinstance(v, datetime) else v


def _diff(obj, changes: dict) -> tuple[dict, dict]:
    """(avant, après) limités aux champs réellement modifiés."""
    before, after = {}, {}
    for k, v in changes.items():
        if getattr(obj, k) != v:
            before[k], after[k] = _val(getattr(obj, k)), _val(v)
    return before, after


def _revoke_sessions(db: DbSession, user: User) -> int:
    return (db.query(Session)
            .filter(Session.user_id == user.id, Session.revoked.is_(False))
            .update({"revoked": True}, synchronize_session=False))


def _check_ttl(value) -> None:
    if value is not None and value < 1:
        raise ValueError("Le TTL maximum doit être d'au moins 1 jour.")


def _next_review(settings: Settings) -> datetime:
    return utcnow() + timedelta(days=settings.user_review_interval_days)


def _protect_last_admin(db: DbSession, user: User, what: str) -> None:
    if policy.is_last_active_admin(db, user):
        raise ValueError(f"Impossible de {what} le dernier administrateur actif.")


def _apply_fields(db: DbSession, actor: User, obj, fields: dict, allowed: tuple,
                  action: str, target: str, ip: str | None) -> None:
    unknown = set(fields) - set(allowed)
    if unknown:
        raise ValueError(f"Champ(s) non modifiable(s) : {', '.join(sorted(unknown))}.")
    before, after = _diff(obj, fields)
    if not after:
        return
    for k in after:
        setattr(obj, k, fields[k])
    log_event(db, actor=actor, action=action, target=target, ip=ip,
              details={"before": before, "after": after})
    db.commit()


# ------------------------------------------------------------------- comptes

def create_user(db: DbSession, actor: User, *, email: str, name: str, role_id: int,
                team_ids=(), valid_until: datetime | None = None,
                ttl_max_days: int | None = None, can_permanent: bool | None = None,
                ip: str | None = None, settings: Settings | None = None) -> tuple[User, str]:
    settings = settings or get_settings()
    _require(actor, "user.manage", "créer des comptes")
    email = email.strip().lower()
    if not email:
        raise ValueError("L'adresse e-mail est obligatoire.")
    if db.execute(select(User).filter_by(email=email)).scalar_one_or_none():
        raise ValueError(f"Un compte existe déjà pour {email}.")
    role = db.get(Role, role_id)
    if role is None:
        raise ValueError("Rôle inconnu.")
    team_ids = list(dict.fromkeys(team_ids))
    teams = [db.get(Team, t) for t in team_ids]
    if any(t is None for t in teams):
        raise ValueError("Équipe inconnue.")
    _check_ttl(ttl_max_days)
    user = User(email=email, name=name.strip(), role_id=role.id, valid_until=valid_until,
                ttl_max_days=ttl_max_days, can_permanent=can_permanent,
                next_review_at=_next_review(settings))
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ValueError(f"Un compte existe déjà pour {email}.") from None
    for t in teams:
        db.add(TeamMember(team_id=t.id, user_id=user.id))
    temp = security.generate_temp_password()
    security.set_password(db, user, temp, must_change=True, settings=settings)
    log_event(db, actor=actor, action=Actions.USER_CREATED, target=email, ip=ip, details={
        "before": {},
        "after": {"name": user.name, "role": role.name, "teams": [t.name for t in teams],
                  "valid_until": _val(valid_until), "ttl_max_days": ttl_max_days,
                  "can_permanent": can_permanent}})
    db.commit()
    return user, temp


def update_user(db: DbSession, actor: User, user: User, *, ip: str | None = None,
                **fields) -> User:
    _require(actor, "user.manage", "modifier des comptes")
    _check_ttl(fields.get("ttl_max_days"))
    if "name" in fields:
        fields["name"] = fields["name"].strip()
    vu = fields.get("valid_until")
    if vu is not None and vu <= utcnow():
        _protect_last_admin(db, user, "faire expirer")
    _apply_fields(db, actor, user, fields, _USER_FIELDS, Actions.USER_UPDATED, user.email, ip)
    return user


def set_role(db: DbSession, actor: User, user: User, role_id: int,
             ip: str | None = None) -> User:
    _require(actor, "user.manage", "changer le rôle des comptes")
    role = db.get(Role, role_id)
    if role is None:
        raise ValueError("Rôle inconnu.")
    if role.id == user.role_id:
        return user
    if not policy.role_is_admin(db, role.id):
        _protect_last_admin(db, user, "rétrograder")
    old = db.get(Role, user.role_id)
    user.role_id = role.id
    log_event(db, actor=actor, action=Actions.USER_ROLE_CHANGED, target=user.email, ip=ip,
              details={"before": {"role": old.name}, "after": {"role": role.name}})
    db.commit()
    return user


def _suspend(db: DbSession, actor: User | None, user: User, reason: str,
             ip: str | None) -> None:
    if user.state != "active":
        raise ValueError("Seul un compte actif peut être suspendu.")
    _protect_last_admin(db, user, "suspendre")
    before = {"state": user.state, "suspension_reason": user.suspension_reason}
    user.state = "suspended"
    user.suspension_reason = reason
    _revoke_sessions(db, user)
    log_event(db, actor=actor, action=Actions.USER_SUSPENDED, target=user.email, ip=ip,
              details={"before": before,
                       "after": {"state": "suspended", "suspension_reason": reason}})


def suspend(db: DbSession, actor: User, user: User, reason: str = "manuel",
            ip: str | None = None) -> User:
    _require(actor, "user.manage", "suspendre des comptes")
    _suspend(db, actor, user, (reason or "").strip() or "manuel", ip)
    db.commit()
    return user


def disable(db: DbSession, actor: User, user: User, ip: str | None = None) -> User:
    """Désactivation définitive ; seul un compte avec user.manage pourra le réactiver."""
    _require(actor, "user.manage", "désactiver des comptes")
    if user.state == "disabled":
        raise ValueError("Le compte est déjà désactivé.")
    _protect_last_admin(db, user, "désactiver")
    before = {"state": user.state, "suspension_reason": user.suspension_reason}
    user.state = "disabled"
    user.suspension_reason = None
    _revoke_sessions(db, user)
    log_event(db, actor=actor, action=Actions.USER_DISABLED, target=user.email, ip=ip,
              details={"before": before, "after": {"state": "disabled", "suspension_reason": None}})
    db.commit()
    return user


def reactivate(db: DbSession, actor: User, user: User, ip: str | None = None,
               settings: Settings | None = None) -> User:
    """Réactive un compte suspendu ou désactivé (user.manage, y compris pour « désactivé »)."""
    settings = settings or get_settings()
    _require(actor, "user.manage", "réactiver des comptes")
    if user.state == "active":
        raise ValueError("Le compte est déjà actif.")
    before = {"state": user.state, "suspension_reason": user.suspension_reason,
              "failed_logins": user.failed_logins, "locked_until": _val(user.locked_until),
              "next_review_at": _val(user.next_review_at)}
    user.state = "active"
    user.suspension_reason = None
    user.failed_logins = 0
    user.locked_until = None
    user.next_review_at = _next_review(settings)
    log_event(db, actor=actor, action=Actions.USER_REACTIVATED, target=user.email, ip=ip,
              details={"before": before,
                       "after": {"state": "active", "suspension_reason": None,
                                 "failed_logins": 0, "locked_until": None,
                                 "next_review_at": _val(user.next_review_at)}})
    db.commit()
    return user


def unlock(db: DbSession, actor: User, user: User, ip: str | None = None) -> User:
    _require(actor, "user.manage", "déverrouiller des comptes")
    before = {"failed_logins": user.failed_logins, "locked_until": _val(user.locked_until)}
    user.failed_logins = 0
    user.locked_until = None
    log_event(db, actor=actor, action=Actions.USER_UNLOCKED, target=user.email, ip=ip,
              details={"before": before, "after": {"failed_logins": 0, "locked_until": None}})
    db.commit()
    return user


def admin_reset_password(db: DbSession, actor: User, user: User, ip: str | None = None,
                         settings: Settings | None = None) -> str:
    """Mot de passe temporaire, à afficher une seule fois ; sessions révoquées."""
    _require(actor, "user.manage", "réinitialiser des mots de passe")
    temp = security.generate_temp_password()
    security.set_password(db, user, temp, must_change=True, settings=settings)
    log_event(db, actor=actor, action=Actions.AUTH_PASSWORD_RESET_BY_ADMIN, target=user.email,
              ip=ip, details={"before": {}, "after": {"must_change_password": True}})
    db.commit()
    return temp


def revoke_sessions(db: DbSession, actor: User, user: User, ip: str | None = None) -> int:
    _require(actor, "user.manage", "révoquer des sessions")
    n = _revoke_sessions(db, user)
    log_event(db, actor=actor, action=Actions.USER_SESSIONS_REVOKED, target=user.email, ip=ip,
              details={"before": {}, "after": {"revoked": n}})
    db.commit()
    return n


# ------------------------------------------------------- équipes, périmètres

def create_team(db: DbSession, actor: User, *, name: str, ttl_max_days: int | None = None,
                can_permanent: bool | None = None, ip: str | None = None) -> Team:
    _require(actor, "team.manage", "gérer les équipes")
    name = name.strip()
    if not name:
        raise ValueError("Le nom de l'équipe est obligatoire.")
    if db.execute(select(Team).filter_by(name=name)).scalar_one_or_none():
        raise ValueError(f"L'équipe {name} existe déjà.")
    _check_ttl(ttl_max_days)
    team = Team(name=name, ttl_max_days=ttl_max_days, can_permanent=can_permanent)
    db.add(team)
    db.flush()
    log_event(db, actor=actor, action=Actions.TEAM_CREATED, target=name, ip=ip, details={
        "before": {}, "after": {"name": name, "ttl_max_days": ttl_max_days,
                                "can_permanent": can_permanent}})
    db.commit()
    return team


def update_team(db: DbSession, actor: User, team: Team, *, ip: str | None = None,
                **fields) -> Team:
    _require(actor, "team.manage", "gérer les équipes")
    _check_ttl(fields.get("ttl_max_days"))
    if "name" in fields:
        fields["name"] = fields["name"].strip()
        other = db.execute(select(Team).filter_by(name=fields["name"])).scalar_one_or_none()
        if not fields["name"] or (other is not None and other.id != team.id):
            raise ValueError("Nom d'équipe invalide ou déjà utilisé.")
    _apply_fields(db, actor, team, fields, _TEAM_FIELDS, Actions.TEAM_UPDATED, team.name, ip)
    return team


def add_member(db: DbSession, actor: User, team: Team, user: User,
               ip: str | None = None) -> None:
    _require(actor, "team.manage", "gérer les équipes")
    if db.get(TeamMember, (team.id, user.id)) is not None:
        raise ValueError(f"{user.email} est déjà membre de {team.name}.")
    db.add(TeamMember(team_id=team.id, user_id=user.id))
    log_event(db, actor=actor, action=Actions.TEAM_MEMBER_ADDED, target=team.name, ip=ip,
              details={"before": {}, "after": {"member": user.email}})
    db.commit()


def remove_member(db: DbSession, actor: User, team: Team, user: User,
                  ip: str | None = None) -> None:
    _require(actor, "team.manage", "gérer les équipes")
    member = db.get(TeamMember, (team.id, user.id))
    if member is None:
        raise ValueError(f"{user.email} n'est pas membre de {team.name}.")
    db.delete(member)
    log_event(db, actor=actor, action=Actions.TEAM_MEMBER_REMOVED, target=team.name, ip=ip,
              details={"before": {"member": user.email}, "after": {}})
    db.commit()


def add_scope(db: DbSession, actor: User, *, cidr: str, team_id: int | None = None,
              user_id: int | None = None, ip: str | None = None) -> Scope:
    _require(actor, "team.manage", "gérer les périmètres")
    if (team_id is None) == (user_id is None):
        raise ValueError("Un périmètre appartient à une équipe ou à un utilisateur, pas aux deux.")
    owner = db.get(Team, team_id) if team_id is not None else db.get(User, user_id)
    if owner is None:
        raise ValueError("Propriétaire du périmètre inconnu.")
    try:
        value, _net, _changed = netutil.normalize(cidr)
    except ValueError:
        raise ValueError(f"Périmètre invalide : {cidr.strip()!r}.") from None
    owner_filter = Scope.team_id == team_id if team_id is not None else Scope.user_id == user_id
    if db.execute(select(Scope).where(owner_filter, Scope.cidr == value)).first():
        raise ValueError(f"Le périmètre {value} existe déjà pour ce propriétaire.")
    scope = Scope(cidr=value, team_id=team_id, user_id=user_id)
    db.add(scope)
    db.flush()
    label = f"équipe {owner.name}" if team_id is not None else f"utilisateur {owner.email}"
    log_event(db, actor=actor, action=Actions.SCOPE_ADDED, target=value, ip=ip,
              details={"before": {}, "after": {"cidr": value, "owner": label}})
    db.commit()
    return scope


def remove_scope(db: DbSession, actor: User, scope: Scope, ip: str | None = None) -> None:
    _require(actor, "team.manage", "gérer les périmètres")
    if scope.team_id is not None:
        label = f"équipe {db.get(Team, scope.team_id).name}"
    else:
        label = f"utilisateur {db.get(User, scope.user_id).email}"
    cidr = scope.cidr
    db.delete(scope)
    log_event(db, actor=actor, action=Actions.SCOPE_REMOVED, target=cidr, ip=ip,
              details={"before": {"cidr": cidr, "owner": label}, "after": {}})
    db.commit()


# -------------------------------------------------------------------- rôles

def _clean_perms(perms) -> list[str]:
    perms = set(perms)
    unknown = perms - set(policy.PERMISSIONS)
    if unknown:
        raise ValueError(f"Permission(s) inconnue(s) : {', '.join(sorted(unknown))}.")
    return sorted(perms)


def create_role(db: DbSession, actor: User, name: str, perms, ip: str | None = None) -> Role:
    _require(actor, "role.manage", "gérer les rôles")
    name = name.strip()
    if not name:
        raise ValueError("Le nom du rôle est obligatoire.")
    if db.execute(select(Role).filter_by(name=name)).scalar_one_or_none():
        raise ValueError(f"Le rôle {name} existe déjà.")
    perms = _clean_perms(perms)
    role = Role(name=name, locked=False)
    db.add(role)
    db.flush()
    for p in perms:
        db.add(RolePermission(role_id=role.id, permission=p))
    log_event(db, actor=actor, action=Actions.ROLE_CREATED, target=name, ip=ip,
              details={"before": {}, "after": {"permissions": perms}})
    db.commit()
    return role


def update_role(db: DbSession, actor: User, role: Role, *, name: str | None = None,
                perms=None, ip: str | None = None) -> Role:
    _require(actor, "role.manage", "gérer les rôles")
    if role.locked:
        raise ValueError(f"Le rôle {role.name} est verrouillé.")
    before, after = {}, {}
    if name is not None and name.strip() != role.name:
        name = name.strip()
        if not name or db.execute(select(Role).filter_by(name=name)).scalar_one_or_none():
            raise ValueError("Nom de rôle invalide ou déjà utilisé.")
        before["name"], after["name"] = role.name, name
    if perms is not None:
        new = _clean_perms(perms)
        old = sorted(policy._role_permissions(db, role.id))
        if new != old:
            before["permissions"], after["permissions"] = old, new
    if not after:
        return role
    had_admin = policy.has_active_admin(db)
    if "name" in after:
        role.name = after["name"]
    if "permissions" in after:
        db.query(RolePermission).filter_by(role_id=role.id).delete(synchronize_session=False)
        for p in after["permissions"]:
            db.add(RolePermission(role_id=role.id, permission=p))
    db.flush()
    if had_admin and not policy.has_active_admin(db):
        db.rollback()
        raise ValueError("Cette modification retirerait le dernier administrateur actif.")
    log_event(db, actor=actor, action=Actions.ROLE_UPDATED, target=role.name, ip=ip,
              details={"before": before, "after": after})
    db.commit()
    return role


# ------------------------------------------------------------- revue des comptes

def review_user(db: DbSession, reviewer: User, user: User, *, keep: bool,
                ip: str | None = None, settings: Settings | None = None) -> User:
    settings = settings or get_settings()
    if not policy.can_review_user(reviewer, user):
        raise PermissionError("Vous n'avez pas le droit de revoir ce compte.")
    if user.state != "active":
        raise ValueError("Seul un compte actif peut être revu.")
    if not keep:
        _suspend(db, reviewer, user, "revue", ip)
        db.commit()
        return user
    now = utcnow()
    nxt = now + timedelta(days=settings.user_review_interval_days)
    before = {"last_reviewed_at": _val(user.last_reviewed_at),
              "next_review_at": _val(user.next_review_at)}
    user.last_reviewed_at = now
    user.last_reviewed_by_id = reviewer.id
    user.next_review_at = nxt
    log_event(db, actor=reviewer, action=Actions.USER_REVIEWED, target=user.email, ip=ip,
              details={"before": before,
                       "after": {"last_reviewed_at": _val(now), "next_review_at": _val(nxt)}})
    db.commit()
    return user


# --------------------------------------------------------------------- jobs

def users_review_due(db: DbSession) -> list[User]:
    now = utcnow()
    return list(db.scalars(
        select(User).where(User.state == "active", User.next_review_at.is_not(None),
                           User.next_review_at <= now).order_by(User.id)))


def _auto_suspend(db: DbSession, users: list[User], reason: str) -> int:
    count = 0
    for user in users:
        if user.state != "active" or policy.is_last_active_admin(db, user):
            continue
        _suspend(db, None, user, reason, None)
        count += 1
    if count:
        db.commit()
    return count


def suspend_overdue_reviews(db: DbSession, settings: Settings | None = None) -> int:
    settings = settings or get_settings()
    limit = utcnow() - timedelta(days=settings.user_review_grace_days)
    users = list(db.scalars(
        select(User).where(User.state == "active", User.next_review_at.is_not(None),
                           User.next_review_at <= limit).order_by(User.id)))
    return _auto_suspend(db, users, "revue non faite")


def suspend_inactive(db: DbSession, settings: Settings | None = None) -> int:
    settings = settings or get_settings()
    limit = utcnow() - timedelta(days=settings.inactivity_suspend_days)
    users = [u for u in db.scalars(select(User).where(User.state == "active").order_by(User.id))
             if (u.last_login_at or u.created_at) <= limit]
    return _auto_suspend(db, users, "inactivité")


def suspend_expired_accounts(db: DbSession) -> int:
    now = utcnow()
    users = list(db.scalars(
        select(User).where(User.state == "active", User.valid_until.is_not(None),
                           User.valid_until <= now).order_by(User.id)))
    return _auto_suspend(db, users, "expiration")


# ---------------------------------------------------------------- démarrage

def bootstrap_admin(db: DbSession, settings: Settings | None = None) -> User | None:
    settings = settings or get_settings()
    email = settings.bootstrap_admin_email.strip().lower()
    password = settings.bootstrap_admin_password
    if not email or not password:
        return None
    policy.seed_roles(db)
    if policy.has_active_admin(db):
        db.commit()
        return None
    admin_role = db.execute(select(Role).filter_by(name=policy.ADMIN_ROLE)).scalar_one()
    if security.check_password_policy(db, None, password, settings):
        logger.warning("le mot de passe de l'admin initial ne respecte pas la politique : "
                       "à changer dès la première connexion")
    now = utcnow()
    user = db.execute(select(User).filter_by(email=email)).scalar_one_or_none()
    if user is None:
        user = User(email=email, name="Administrateur", role_id=admin_role.id,
                    next_review_at=_next_review(settings))
        db.add(user)
        db.flush()
        security.set_password(db, user, password, must_change=False, settings=settings)
        log_event(db, actor=None, action=Actions.USER_CREATED, target=email,
                  details={"before": {}, "after": {"role": admin_role.name, "bootstrap": True}})
    else:
        old_role = db.get(Role, user.role_id)
        before = {"role": old_role.name if old_role else None, "state": user.state,
                  "valid_until": _val(user.valid_until)}
        user.role_id = admin_role.id
        user.state = "active"
        user.suspension_reason = None
        user.failed_logins = 0
        user.locked_until = None
        if user.valid_until is not None and user.valid_until <= now:
            user.valid_until = None
        user.next_review_at = _next_review(settings)
        if user.password_hash is None:
            security.set_password(db, user, password, must_change=False, settings=settings)
        log_event(db, actor=None, action=Actions.USER_REACTIVATED, target=email,
                  details={"before": before,
                           "after": {"role": admin_role.name, "state": "active",
                                     "valid_until": _val(user.valid_until), "bootstrap": True}})
    db.commit()
    return user
