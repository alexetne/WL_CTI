"""Service des comptes, équipes, rôles et cycle de vie (suspensions, revues, démarrage)."""
import functools
import hmac
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from app import mailer, netutil, policy, security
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
        raise policy.AccessDenied(f"Vous n'avez pas le droit de {what}.")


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


class LastAdminError(ValueError):
    pass


@dataclass(frozen=True)
class UserReviewDue:
    user_id: int
    email: str
    name: str
    reviewer_emails: tuple[str, ...]


def _protect_last_admin(db: DbSession, user: User, what: str) -> None:
    """Règle unique : le dernier compte admin d'état « active » (même expiré) est intouchable."""
    if policy.is_last_admin_account(db, user):
        raise LastAdminError(f"Impossible de {what} le dernier administrateur actif.")


def _tx(fn):
    """Aucune transaction ouverte à la sortie : rollback sur erreur et sur sortie sans commit
    (BEGIN IMMEDIATE : toute lecture prend le verrou d'écriture).

    Une fonction de service est une unité de travail : _tx ne doit jamais s'exécuter dans un
    autre _tx ni dans un savepoint, et refuse un travail en attente de l'appelant (qui doit
    commiter le sien avant l'appel)."""
    @functools.wraps(fn)
    def wrapper(db, *args, **kwargs):
        if db.get_nested_transaction() is not None:
            raise RuntimeError("service appelé dans un savepoint")
        if db.new or db.dirty or db.deleted:
            raise RuntimeError("travail en attente avant appel de service")
        try:
            result = fn(db, *args, **kwargs)
        except BaseException:
            db.rollback()
            raise
        if db.in_transaction():
            db.rollback()
        return result
    return wrapper


def _can_admin(actor: User, user: User, what: str) -> None:
    if actor.id == user.id:
        raise policy.AccessDenied(f"Vous ne pouvez pas {what} votre propre compte.")
    if not policy.can_administer_user(actor, user):
        raise policy.AccessDenied(f"Vous n'avez pas le droit de {what} ce compte.")


def _can_grant(actor: User, user: User) -> None:
    """Équipes et périmètres personnels : pas sur un compte plus privilégié que soi."""
    if not policy.can_manage_user_grants(actor, user):
        raise policy.AccessDenied("Vous ne pouvez pas modifier les équipes ou les périmètres "
                                  "d'un compte plus privilégié que le vôtre.")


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

@_tx
def create_user(db: DbSession, actor: User, *, email: str, name: str, role_id: int,
                team_ids=(), valid_until: datetime | None = None,
                ttl_max_days: int | None = None, can_permanent: bool | None = None,
                ip: str | None = None, settings: Settings | None = None,
                temp: tuple[str, str] | None = None) -> tuple[User, str]:
    """`temp` : (mot de passe temporaire, hash) calculés par l'appelant hors transaction
    (`security.temp_password_with_hash`) ; à défaut, calculés ici. Le mail « compte créé »
    (sans mot de passe) est mis en file dans la même transaction."""
    settings = settings or get_settings()
    _require(actor, "user.manage", "créer des comptes")
    if not policy.can_assign_role(actor, role_id):
        raise policy.AccessDenied("Vous ne pouvez pas attribuer un rôle plus privilégié que le vôtre.")
    team_ids = list(dict.fromkeys(team_ids))
    if team_ids and not policy.has(actor, "team.manage"):
        raise policy.AccessDenied("Vous n'avez pas le droit d'affecter des équipes.")
    email = email.strip().lower()
    if not email:
        raise ValueError("L'adresse e-mail est obligatoire.")
    if db.execute(select(User).filter_by(email=email)).scalar_one_or_none():
        raise ValueError(f"Un compte existe déjà pour {email}.")
    role = db.get(Role, role_id)
    if role is None:
        raise ValueError("Rôle inconnu.")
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
    temp, temp_hash = temp or (security.generate_temp_password(), None)
    security.set_password(db, user, temp, must_change=True, settings=settings, new_hash=temp_hash)
    # le mot de passe temporaire n'est jamais mis dans le mail
    mailer.queue(db, [user.email], "account_created", name=user.name, email=user.email)
    log_event(db, actor=actor, action=Actions.USER_CREATED, target=email, ip=ip, details={
        "before": {},
        "after": {"name": user.name, "role": role.name, "teams": [t.name for t in teams],
                  "valid_until": _val(valid_until), "ttl_max_days": ttl_max_days,
                  "can_permanent": can_permanent}})
    db.commit()
    return user, temp


@_tx
def update_user(db: DbSession, actor: User, user: User, *, ip: str | None = None,
                **fields) -> User:
    _can_admin(actor, user, "modifier")
    _check_ttl(fields.get("ttl_max_days"))
    if "name" in fields:
        fields["name"] = fields["name"].strip()
    if fields.get("valid_until") is not None:
        _protect_last_admin(db, user, "limiter la validité du")
    _apply_fields(db, actor, user, fields, _USER_FIELDS, Actions.USER_UPDATED, user.email, ip)
    return user


@_tx
def set_role(db: DbSession, actor: User, user: User, role_id: int,
             ip: str | None = None) -> User:
    _can_admin(actor, user, "changer le rôle de")
    role = db.get(Role, role_id)
    if role is None:
        raise ValueError("Rôle inconnu.")
    if not policy.can_assign_role(actor, role.id):
        raise policy.AccessDenied("Vous ne pouvez pas attribuer un rôle plus privilégié que le vôtre.")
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
    db.flush()
    log_event(db, actor=actor, action=Actions.USER_SUSPENDED, target=user.email, ip=ip,
              details={"before": before,
                       "after": {"state": "suspended", "suspension_reason": reason}})


@_tx
def suspend(db: DbSession, actor: User, user: User, reason: str = "manuel",
            ip: str | None = None) -> User:
    _can_admin(actor, user, "suspendre")
    _suspend(db, actor, user, (reason or "").strip() or "manuel", ip)
    db.commit()
    return user


@_tx
def disable(db: DbSession, actor: User, user: User, ip: str | None = None) -> User:
    """Désactivation définitive ; seul un compte avec user.manage pourra le réactiver."""
    _can_admin(actor, user, "désactiver")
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


@_tx
def reactivate(db: DbSession, actor: User, user: User, ip: str | None = None,
               settings: Settings | None = None, valid_until: datetime | None = None) -> User:
    """Réactive un compte suspendu ou désactivé (« désactivé » : admin seulement).

    Refusée si la fin de validité est dépassée, sauf nouvelle date future fournie."""
    settings = settings or get_settings()
    _can_admin(actor, user, "réactiver")
    if not policy.can_reactivate_user(actor, user):
        raise policy.AccessDenied("Seul un administrateur peut réactiver un compte désactivé.")
    if user.state == "active":
        raise ValueError("Le compte est déjà actif.")
    now = utcnow()
    if valid_until is not None:
        if valid_until <= now:
            raise ValueError("La nouvelle fin de validité doit être dans le futur.")
    elif user.valid_until is not None and user.valid_until <= now:
        raise ValueError("La fin de validité du compte est dépassée : indiquez une nouvelle date.")
    before = {"state": user.state, "suspension_reason": user.suspension_reason,
              "failed_logins": user.failed_logins, "locked_until": _val(user.locked_until),
              "next_review_at": _val(user.next_review_at), "valid_until": _val(user.valid_until)}
    if valid_until is not None:
        user.valid_until = valid_until
    user.reactivated_at = now
    user.state = "active"
    user.suspension_reason = None
    user.failed_logins = 0
    user.locked_until = None
    user.next_review_at = _next_review(settings)
    log_event(db, actor=actor, action=Actions.USER_REACTIVATED, target=user.email, ip=ip,
              details={"before": before,
                       "after": {"state": "active", "suspension_reason": None,
                                 "failed_logins": 0, "locked_until": None,
                                 "next_review_at": _val(user.next_review_at),
                                 "valid_until": _val(user.valid_until)}})
    db.commit()
    return user


@_tx
def unlock(db: DbSession, actor: User, user: User, ip: str | None = None) -> User:
    _can_admin(actor, user, "déverrouiller")
    before = {"failed_logins": user.failed_logins, "locked_until": _val(user.locked_until)}
    user.failed_logins = 0
    user.locked_until = None
    log_event(db, actor=actor, action=Actions.USER_UNLOCKED, target=user.email, ip=ip,
              details={"before": before, "after": {"failed_logins": 0, "locked_until": None}})
    db.commit()
    return user


@_tx
def admin_reset_password(db: DbSession, actor: User, user: User, ip: str | None = None,
                         settings: Settings | None = None,
                         temp: tuple[str, str] | None = None) -> str:
    """Mot de passe temporaire, à afficher une seule fois ; sessions révoquées.

    `temp` : (mot de passe, hash) calculés hors transaction par l'appelant ; sinon ici."""
    _can_admin(actor, user, "réinitialiser le mot de passe de")
    temp, temp_hash = temp or (security.generate_temp_password(), None)
    security.set_password(db, user, temp, must_change=True, settings=settings, new_hash=temp_hash)
    log_event(db, actor=actor, action=Actions.AUTH_PASSWORD_RESET_BY_ADMIN, target=user.email,
              ip=ip, details={"before": {}, "after": {"must_change_password": True}})
    db.commit()
    return temp


@_tx
def revoke_sessions(db: DbSession, actor: User, user: User, ip: str | None = None) -> int:
    _can_admin(actor, user, "révoquer les sessions de")
    n = _revoke_sessions(db, user)
    log_event(db, actor=actor, action=Actions.USER_SESSIONS_REVOKED, target=user.email, ip=ip,
              details={"before": {}, "after": {"revoked": n}})
    db.commit()
    return n


@_tx
def revoke_own_session(db: DbSession, user: User, handle: str, ip: str | None = None) -> str:
    """Révoque la session de `user` désignée par son identifiant opaque (`security.session_handle`)
    et renvoie l'id de cette session. LookupError si inconnu, déjà révoquée ou à un autre
    (même réponse : on ne révèle pas l'existence). Seules les sessions de `user` sont parcourues."""
    settings = get_settings()
    for sess in db.scalars(select(Session).where(Session.user_id == user.id,
                                                 Session.revoked.is_(False))):
        if hmac.compare_digest(security.session_handle(sess.id, settings).encode(),
                               handle.encode()):
            break
    else:
        raise LookupError("session introuvable")
    sess.revoked = True
    log_event(db, actor=user, action=Actions.USER_SESSION_REVOKED, target=user.email, ip=ip,
              details={"before": {}, "after": {"revoked": 1, "session_ip": sess.ip,
                                               "session_created_at": _val(sess.created_at)}})
    db.commit()
    return sess.id


# ------------------------------------------------------- équipes, périmètres

@_tx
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


@_tx
def update_team(db: DbSession, actor: User, team: Team, *, ip: str | None = None,
                **fields) -> Team:
    _require(actor, "team.manage", "gérer les équipes")
    if not policy.can_update_team(actor, team, fields):
        raise policy.AccessDenied("Vous ne pouvez pas élargir les droits de votre propre équipe.")
    _check_ttl(fields.get("ttl_max_days"))
    if "name" in fields:
        fields["name"] = fields["name"].strip()
        other = db.execute(select(Team).filter_by(name=fields["name"])).scalar_one_or_none()
        if not fields["name"] or (other is not None and other.id != team.id):
            raise ValueError("Nom d'équipe invalide ou déjà utilisé.")
    _apply_fields(db, actor, team, fields, _TEAM_FIELDS, Actions.TEAM_UPDATED, team.name, ip)
    return team


@_tx
def add_member(db: DbSession, actor: User, team: Team, user: User,
               ip: str | None = None) -> None:
    _require(actor, "team.manage", "gérer les équipes")
    if not policy.can_grant_to_self(actor, user_id=user.id):
        raise policy.AccessDenied("Vous ne pouvez pas vous ajouter vous-même à une équipe.")
    _can_grant(actor, user)
    if db.get(TeamMember, (team.id, user.id)) is not None:
        raise ValueError(f"{user.email} est déjà membre de {team.name}.")
    db.add(TeamMember(team_id=team.id, user_id=user.id))
    log_event(db, actor=actor, action=Actions.TEAM_MEMBER_ADDED, target=team.name, ip=ip,
              details={"before": {}, "after": {"member": user.email}})
    db.commit()


@_tx
def remove_member(db: DbSession, actor: User, team: Team, user: User,
                  ip: str | None = None) -> None:
    _require(actor, "team.manage", "gérer les équipes")
    _can_grant(actor, user)
    member = db.get(TeamMember, (team.id, user.id))
    if member is None:
        raise ValueError(f"{user.email} n'est pas membre de {team.name}.")
    db.delete(member)
    log_event(db, actor=actor, action=Actions.TEAM_MEMBER_REMOVED, target=team.name, ip=ip,
              details={"before": {"member": user.email}, "after": {}})
    db.commit()


@_tx
def add_scope(db: DbSession, actor: User, *, cidr: str, team_id: int | None = None,
              user_id: int | None = None, ip: str | None = None) -> Scope:
    _require(actor, "team.manage", "gérer les périmètres")
    if (team_id is None) == (user_id is None):
        raise ValueError("Un périmètre appartient à une équipe ou à un utilisateur, pas aux deux.")
    if not policy.can_grant_to_self(actor, user_id=user_id, team_id=team_id):
        raise policy.AccessDenied("Vous ne pouvez pas vous ajouter un périmètre à vous-même.")
    owner = db.get(Team, team_id) if team_id is not None else db.get(User, user_id)
    if owner is None:
        raise ValueError("Propriétaire du périmètre inconnu.")
    if user_id is not None:
        _can_grant(actor, owner)
    try:
        value, _net, changed = netutil.normalize(cidr)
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
              details={"before": {},
                       "after": {"cidr": value, "owner": label,
                                 **({"raw": cidr.strip()} if changed else {})}})
    db.commit()
    return scope


@_tx
def remove_scope(db: DbSession, actor: User, scope: Scope, ip: str | None = None) -> None:
    _require(actor, "team.manage", "gérer les périmètres")
    if scope.team_id is not None:
        label = f"équipe {db.get(Team, scope.team_id).name}"
    else:
        owner = db.get(User, scope.user_id)
        _can_grant(actor, owner)
        label = f"utilisateur {owner.email}"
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


@_tx
def create_role(db: DbSession, actor: User, name: str, perms, ip: str | None = None) -> Role:
    _require(actor, "role.manage", "gérer les rôles")
    name = name.strip()
    if not name:
        raise ValueError("Le nom du rôle est obligatoire.")
    if db.execute(select(Role).filter_by(name=name)).scalar_one_or_none():
        raise ValueError(f"Le rôle {name} existe déjà.")
    perms = _clean_perms(perms)
    if not policy.can_define_role(actor, None, set(perms)):
        raise policy.AccessDenied("Vous ne pouvez pas accorder des permissions que vous n'avez pas.")
    role = Role(name=name, locked=False)
    db.add(role)
    db.flush()
    for p in perms:
        db.add(RolePermission(role_id=role.id, permission=p))
    log_event(db, actor=actor, action=Actions.ROLE_CREATED, target=name, ip=ip,
              details={"before": {}, "after": {"permissions": perms}})
    db.commit()
    return role


@_tx
def update_role(db: DbSession, actor: User, role: Role, *, name: str | None = None,
                perms=None, ip: str | None = None) -> Role:
    _require(actor, "role.manage", "gérer les rôles")
    if role.locked:
        raise ValueError(f"Le rôle {role.name} est verrouillé.")
    wanted = (set(_clean_perms(perms)) if perms is not None
              else policy._role_permissions(db, role.id))
    if not policy.can_define_role(actor, role, wanted):
        raise policy.AccessDenied("Vous ne pouvez pas modifier ce rôle avec ces permissions.")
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

@_tx
def review_user(db: DbSession, reviewer: User, user: User, *, keep: bool,
                ip: str | None = None, settings: Settings | None = None) -> User:
    settings = settings or get_settings()
    if not policy.can_review_user(reviewer, user):
        raise policy.AccessDenied("Vous n'avez pas le droit de revoir ce compte.")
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

@_tx
def users_review_due(db: DbSession) -> list[UserReviewDue]:
    """Instantanés (aucun objet ORM ne sort) ; la transaction est fermée au retour."""
    now = utcnow()
    users = db.scalars(
        select(User).where(User.state == "active", User.next_review_at.is_not(None),
                           User.next_review_at <= now).order_by(User.id)).all()
    return [UserReviewDue(u.id, u.email, u.name,
                          tuple(r.email for r in policy.user_reviewers(db, u)))
            for u in users]


def _auto_suspend(db: DbSession, users: list[User], reason: str) -> int:
    """Une suspension par utilisateur, isolée dans son savepoint ; le dernier admin est ignoré."""
    count = 0
    for user in users:
        try:
            with db.begin_nested():
                _suspend(db, None, user, reason, None)
            count += 1
        except LastAdminError:
            logger.info("suspension automatique ignorée pour %s (dernier administrateur)",
                        user.email)
        except Exception:
            logger.exception("suspension automatique impossible pour l'utilisateur %s", user.id)
    if count:
        db.commit()
    return count


@_tx
def suspend_overdue_reviews(db: DbSession, settings: Settings | None = None) -> int:
    settings = settings or get_settings()
    limit = utcnow() - timedelta(days=settings.user_review_grace_days)
    users = list(db.scalars(
        select(User).where(User.state == "active", User.next_review_at.is_not(None),
                           User.next_review_at <= limit).order_by(User.id)))
    return _auto_suspend(db, users, "revue non faite")


@_tx
def suspend_inactive(db: DbSession, settings: Settings | None = None) -> int:
    settings = settings or get_settings()
    limit = utcnow() - timedelta(days=settings.inactivity_suspend_days)
    users = [u for u in db.scalars(select(User).where(User.state == "active").order_by(User.id))
             if max(d for d in (u.last_login_at, u.created_at, u.reactivated_at)
                    if d is not None) <= limit]
    return _auto_suspend(db, users, "inactivité")


@_tx
def suspend_expired_accounts(db: DbSession) -> int:
    now = utcnow()
    users = list(db.scalars(
        select(User).where(User.state == "active", User.valid_until.is_not(None),
                           User.valid_until <= now).order_by(User.id)))
    return _auto_suspend(db, users, "expiration")


# ---------------------------------------------------------------- démarrage

@_tx
def bootstrap_admin(db: DbSession, settings: Settings | None = None) -> User | None:
    settings = settings or get_settings()
    email = settings.bootstrap_admin_email.strip().lower()
    password = settings.bootstrap_admin_password
    if not email or not password:
        return None
    if db.in_transaction():
        db.commit()  # lectures seules de l'appelant (_tx refuse tout travail en attente)
    new_hash = security.hash_password(password)  # argon2 avant la transaction
    policy.seed_roles(db)
    if policy.has_active_admin(db):
        db.commit()
        return None
    admin_role = db.execute(select(Role).filter_by(name=policy.ADMIN_ROLE)).scalar_one()
    weak = bool(security.check_password_policy(db, None, password, settings))
    if weak:
        logger.warning("le mot de passe de l'admin initial ne respecte pas la politique : "
                       "à changer dès la première connexion")
    now = utcnow()
    user = db.execute(select(User).filter_by(email=email)).scalar_one_or_none()
    if user is None:
        user = User(email=email, name="Administrateur", role_id=admin_role.id,
                    next_review_at=_next_review(settings))
        db.add(user)
        db.flush()
        # mot de passe hors politique : changement imposé à la première connexion
        security.set_password(db, user, password, must_change=weak, settings=settings,
                              new_hash=new_hash)
        log_event(db, actor=None, action=Actions.USER_CREATED, target=email,
                  details={"before": {}, "after": {"role": admin_role.name, "bootstrap": True}})
    else:
        old_role = db.get(Role, user.role_id)
        was_active = user.state == "active"
        before = {"role": old_role.name if old_role else None, "state": user.state,
                  "valid_until": _val(user.valid_until)}
        user.role_id = admin_role.id
        user.state = "active"
        user.suspension_reason = None
        user.failed_logins = 0
        user.locked_until = None
        if user.valid_until is not None:
            user.valid_until = None
        if not was_active:
            user.reactivated_at = now
        user.next_review_at = _next_review(settings)
        security.set_password(db, user, password, must_change=True, settings=settings,
                              new_hash=new_hash)
        log_event(db, actor=None,
                  action=Actions.USER_ROLE_CHANGED if was_active else Actions.USER_REACTIVATED,
                  target=email,
                  details={"before": before,
                           "after": {"role": admin_role.name, "state": "active",
                                     "valid_until": None, "bootstrap": True}})
    db.commit()
    return user
