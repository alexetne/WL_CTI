"""Politique d'accès : seul endroit où se prennent les décisions RBAC + ABAC."""
import ipaddress
from dataclasses import dataclass

from sqlalchemy import false, or_, select, true
from sqlalchemy.orm import Session as DbSession, object_session

from app.models import (AuditLog, Entry, Role, RolePermission, Scope, Team,
                        TeamMember, User)
from app.netutil import Network, format_network
from app.timeutil import utcnow

class AccessDenied(PermissionError):
    """Refus RBAC/ABAC levé par les services. Les routes n'attrapent que celui-ci : une
    PermissionError système (EACCES, un OSError) n'est jamais traduite en 403."""


PERMISSIONS: tuple[str, ...] = (
    "entry.read", "entry.add", "entry.add_permanent",
    "entry.manage_own", "entry.manage_team", "entry.manage_all",
    "review.entries", "review.users",
    "log.read_own", "log.read_team", "log.read_all", "log.export",
    "user.manage", "team.manage", "role.manage",
    "system.status", "system.force_overwrite",
)

_LECTEUR = {"entry.read"}
_CONTRIBUTEUR = _LECTEUR | {"entry.add", "entry.manage_own", "log.read_own"}
_RESPONSABLE = _CONTRIBUTEUR | {
    "entry.add_permanent", "entry.manage_team", "review.entries",
    "review.users", "log.read_team",
}
_AUDITEUR = {"entry.read", "log.read_all", "log.export", "system.status"}

DEFAULT_ROLES: dict[str, set[str]] = {
    "Lecteur": _LECTEUR,
    "Contributeur": _CONTRIBUTEUR,
    "Responsable": _RESPONSABLE,
    "Auditeur": _AUDITEUR,
    "Admin": set(PERMISSIONS),
}
ADMIN_ROLE = "Admin"


def seed_roles(db: DbSession) -> None:
    """Crée les rôles par défaut manquants ; ne touche jamais à un rôle existant.

    Flush seulement : l'appelant commite."""
    for name, perms in DEFAULT_ROLES.items():
        if db.execute(select(Role).filter_by(name=name)).scalar_one_or_none():
            continue
        role = Role(name=name, locked=(name == ADMIN_ROLE))
        db.add(role)
        db.flush()
        for p in sorted(perms):
            db.add(RolePermission(role_id=role.id, permission=p))
    db.flush()


def _db(user: User) -> DbSession:
    session = object_session(user)
    if session is None:
        raise RuntimeError("utilisateur détaché de toute session")
    return session


def _is_active(user: User) -> bool:
    if user.state != "active":
        return False
    return user.valid_until is None or user.valid_until > utcnow()


is_active = _is_active


def _role_permissions(db: DbSession, role_id: int) -> set[str]:
    return set(db.scalars(
        select(RolePermission.permission).where(RolePermission.role_id == role_id)))


def permissions_of(user: User) -> set[str]:
    if not _is_active(user):
        return set()
    return _role_permissions(_db(user), user.role_id)


def has(user: User, perm: str) -> bool:
    return perm in permissions_of(user)


def _teams_of(user: User) -> list[Team]:
    return list(_db(user).scalars(
        select(Team).join(TeamMember, TeamMember.team_id == Team.id)
        .where(TeamMember.user_id == user.id)))


def effective_scopes(user: User) -> list[Network]:
    team_ids = [t.id for t in _teams_of(user)]
    cond = Scope.user_id == user.id
    if team_ids:
        cond = cond | Scope.team_id.in_(team_ids)
    nets: list[Network] = []
    for cidr in _db(user).scalars(select(Scope.cidr).where(cond).order_by(Scope.id)):
        net = ipaddress.ip_network(cidr, strict=False)
        if net not in nets:
            nets.append(net)
    return nets


def effective_ttl_max(user: User) -> int | None:
    values = [v for v in [user.ttl_max_days, *(t.ttl_max_days for t in _teams_of(user))]
              if v is not None]
    return max(values) if values else None


def can_add_permanent(user: User) -> bool:
    if not has(user, "entry.add_permanent"):
        return False
    return bool(user.can_permanent) or any(t.can_permanent for t in _teams_of(user))


@dataclass
class Decision:
    allowed: bool
    reason: str = ""


def _deny(reason: str) -> Decision:
    return Decision(False, reason)


@dataclass(frozen=True)
class AddRights:
    """Tout ce que `check_add` lit en base pour un utilisateur, lu une seule fois : un ajout
    en masse décide ensuite chaque ligne sans requête (et hors transaction)."""
    perms: frozenset[str]
    team_ids: tuple[int, ...]
    scopes: tuple[Network, ...]
    collapsed: dict[int, tuple[Network, ...]]
    ttl_max: int | None
    can_permanent: bool


def add_rights(user: User) -> AddRights:
    perms = frozenset(permissions_of(user))
    teams = _teams_of(user)
    scopes = tuple(effective_scopes(user))
    collapsed = {v: tuple(ipaddress.collapse_addresses([s for s in scopes if s.version == v]))
                 for v in (4, 6)}
    ttls = [v for v in [user.ttl_max_days, *(t.ttl_max_days for t in teams)] if v is not None]
    can_perm = ("entry.add_permanent" in perms
                and (bool(user.can_permanent) or any(t.can_permanent for t in teams)))
    return AddRights(perms, tuple(sorted(t.id for t in teams)), scopes, collapsed,
                     max(ttls) if ttls else None, can_perm)


def decide_add(rights: AddRights, net: Network, kind: str, ttl_days: int | None) -> Decision:
    """Même décision que `check_add`, sans accès base."""
    if "entry.add" not in rights.perms:
        return _deny("Vous n'avez pas le droit d'ajouter des entrées.")
    if not any(net.subnet_of(c) for c in rights.collapsed.get(net.version, ())):
        listing = (", ".join(format_network(s) for s in rights.scopes)
                   if rights.scopes else "aucun")
        return _deny(f"{format_network(net)} hors de vos périmètres ({listing})")
    if kind not in ("temp", "perm"):
        return _deny(f"Type d'entrée inconnu : {kind!r}.")
    if kind == "perm":
        if not rights.can_permanent:
            return _deny("Vous n'avez pas le droit d'ajouter une entrée permanente.")
        return Decision(True)
    if ttl_days is None or ttl_days < 1:
        return _deny("Durée invalide : au moins 1 jour est requis.")
    if rights.ttl_max is not None and ttl_days > rights.ttl_max:
        return _deny(f"Durée demandée supérieure à votre maximum ({rights.ttl_max} jours).")
    return Decision(True)


def check_add(user: User, net: Network, kind: str, ttl_days: int | None) -> Decision:
    return decide_add(add_rights(user), net, kind, ttl_days)


def can_use_team_with(rights: AddRights, team_id: int) -> bool:
    """`can_use_team` à partir d'un instantané `add_rights`."""
    if "entry.manage_all" in rights.perms:
        return True
    return "entry.add" in rights.perms and team_id in rights.team_ids


@dataclass
class Rights:
    """Permissions et équipes d'un utilisateur, calculées une fois (2 requêtes) pour une requête
    web ; à passer en `rights=` aux décisions ci-dessous. Même résultat que sans."""
    perms: set[str]
    team_ids: set[int]


def rights_of(user: User) -> Rights:
    return Rights(permissions_of(user), set(team_ids_of(user)))


def can_manage_entry(user: User, entry: Entry, rights: Rights | None = None) -> bool:
    r = rights or rights_of(user)
    if "entry.manage_all" in r.perms:
        return True
    if ("entry.manage_team" in r.perms and entry.team_id is not None
            and entry.team_id in r.team_ids):
        return True
    return "entry.manage_own" in r.perms and entry.author_id == user.id


def team_ids_of(user: User) -> list[int]:
    """Ids des équipes de l'utilisateur, par id croissant."""
    return sorted(t.id for t in _teams_of(user))


def can_use_team(user: User, team_id: int) -> bool:
    """Peut-il rattacher une entrée à cette équipe ?"""
    if has(user, "entry.manage_all"):
        return True
    return has(user, "entry.add") and team_id in team_ids_of(user)


def can_confirm_review(user: User, entry: Entry, rights: Rights | None = None) -> bool:
    r = rights or rights_of(user)
    if can_manage_entry(user, entry, r):
        return True
    return ("review.entries" in r.perms and entry.team_id is not None
            and entry.team_id in r.team_ids)


def can_review_user(reviewer: User, target: User) -> bool:
    if reviewer.id == target.id or not _is_active(reviewer):
        return False
    if has(reviewer, "user.manage"):
        # hiérarchie : pas de revue d'un compte plus privilégié
        return _role_permissions(_db(target), target.role_id) <= permissions_of(reviewer)
    if has(reviewer, "review.users"):
        mine = {t.id for t in _teams_of(reviewer)}
        if not mine & {t.id for t in _teams_of(target)}:
            return False
        # hiérarchie : pas de revue d'un compte plus privilégié
        return _role_permissions(_db(target), target.role_id) <= permissions_of(reviewer)
    return False


def team_user_ids(user: User) -> set[int]:
    """Ids des utilisateurs partageant une équipe avec `user` (lui inclus)."""
    ids = {user.id}
    team_ids = [t.id for t in _teams_of(user)]
    if team_ids:
        ids.update(_db(user).scalars(
            select(TeamMember.user_id).where(TeamMember.team_id.in_(team_ids))))
    return ids


def can_read_log(user: User, log: AuditLog, team_user_ids_: set[int] | None = None,
                 rights: Rights | None = None) -> bool:
    perms = rights.perms if rights else permissions_of(user)
    if "log.read_all" in perms:
        return True
    if "log.read_team" in perms and log.actor_id is not None:
        ids = team_user_ids_ if team_user_ids_ is not None else team_user_ids(user)
        if log.actor_id in ids:
            return True
    return "log.read_own" in perms and log.actor_id == user.id


def log_visibility(user: User, rights: Rights | None = None):
    """Condition SQL équivalente à `can_read_log` (à appliquer à une requête sur AuditLog)."""
    r = rights or rights_of(user)
    if "log.read_all" in r.perms:
        return true()
    conds = []
    if "log.read_team" in r.perms:
        conds.append(AuditLog.actor_id.in_(team_user_ids(user)))  # NULL n'est jamais dans IN
    if "log.read_own" in r.perms:
        conds.append(AuditLog.actor_id == user.id)
    return or_(*conds) if conds else false()


def _active_admins(db: DbSession) -> list[User]:
    admin_role = db.execute(select(Role).filter_by(name=ADMIN_ROLE)).scalar_one_or_none()
    if admin_role is None:
        return []
    required = _role_permissions(db, admin_role.id)
    if not required:
        return []
    return [u for u in db.scalars(select(User).where(User.state == "active").order_by(User.id))
            if _is_active(u) and required <= _role_permissions(db, u.role_id)]


def active_admins(db: DbSession) -> list[User]:
    return _active_admins(db)


def _active_members_with(db: DbSession, team_ids: set[int], perm: str,
                         exclude_id: int | None = None) -> list[User]:
    if not team_ids:
        return []
    users = db.scalars(
        select(User).join(TeamMember, TeamMember.user_id == User.id)
        .where(TeamMember.team_id.in_(team_ids), User.state == "active")
        .distinct().order_by(User.id))
    return [u for u in users
            if _is_active(u) and u.id != exclude_id and perm in _role_permissions(db, u.role_id)]


def entry_responsibles(db: DbSession, entry: Entry) -> list[User]:
    team_ids = {entry.team_id} if entry.team_id is not None else set()
    return _active_members_with(db, team_ids, "review.entries") or _active_admins(db)


def escalation_recipients(db: DbSession, entry: Entry) -> list[User]:
    """Revue dépassée (§5.2, §6.2) : Responsables de l'équipe (hors auteur) et admins actifs."""
    team_ids = {entry.team_id} if entry.team_id is not None else set()
    out = _active_members_with(db, team_ids, "review.entries", exclude_id=entry.author_id)
    ids = {u.id for u in out}
    out += [a for a in _active_admins(db) if a.id not in ids]
    return out


def is_active_admin(db: DbSession, user: User) -> bool:
    return any(a.id == user.id for a in _active_admins(db))


def sees_escalation(user: User, entry: Entry, rights: Rights, admin: bool) -> bool:
    """Escalade affichée dans « À traiter » : mêmes personnes que `escalation_recipients`,
    plus les détenteurs de entry.manage_all. `admin` : `is_active_admin`, calculé une fois."""
    if admin or "entry.manage_all" in rights.perms:
        return True
    return ("review.entries" in rights.perms and entry.team_id is not None
            and entry.team_id in rights.team_ids and entry.author_id != user.id)


def user_reviewers(db: DbSession, user: User) -> list[User]:
    team_ids = {t.id for t in _teams_of(user)}
    candidates = [c for c in _active_members_with(db, team_ids, "review.users", exclude_id=user.id)
                  if can_review_user(c, user)]
    return (candidates
            or [a for a in _active_admins(db) if a.id != user.id])


def is_last_active_admin(db: DbSession, user: User) -> bool:
    admins = _active_admins(db)
    return any(a.id == user.id for a in admins) and len(admins) == 1


def has_active_admin(db: DbSession) -> bool:
    return bool(_active_admins(db))


def role_is_admin(db: DbSession, role_id: int) -> bool:
    """Le rôle porte-t-il toutes les permissions du rôle Admin ?"""
    admin_role = db.execute(select(Role).filter_by(name=ADMIN_ROLE)).scalar_one_or_none()
    if admin_role is None:
        return False
    return _role_permissions(db, admin_role.id) <= _role_permissions(db, role_id)


# --- administration des comptes, rôles et équipes (hiérarchie, pas d'auto-administration)

def holds_all_permissions(user: User) -> bool:
    """Porte-t-il toutes les permissions du rôle Admin (lues en base, pas la constante) ?"""
    db = _db(user)
    admin_role = db.execute(select(Role).filter_by(name=ADMIN_ROLE)).scalar_one_or_none()
    if admin_role is None:
        return False
    return _role_permissions(db, admin_role.id) <= permissions_of(user)


def can_administer_user(actor: User, target: User) -> bool:
    """user.manage, jamais sur soi-même, jamais sur un compte plus privilégié."""
    if actor.id == target.id or not has(actor, "user.manage"):
        return False
    return _role_permissions(_db(target), target.role_id) <= permissions_of(actor)


def can_manage_user_grants(actor: User, target: User) -> bool:
    """Équipes et périmètres personnels d'un compte (team.manage, vérifié par le service) :
    jamais sur un compte plus privilégié que soi. L'auto-attribution relève de
    `can_grant_to_self` ; se retirer soi-même un droit reste permis."""
    return _role_permissions(_db(target), target.role_id) <= permissions_of(actor)


def can_reactivate_user(actor: User, target: User) -> bool:
    """Un compte « désactivé » (définitif) n'est réactivable que par un admin."""
    if not can_administer_user(actor, target):
        return False
    return target.state != "disabled" or holds_all_permissions(actor)


def can_assign_role(actor: User, role_id: int) -> bool:
    """On ne peut attribuer qu'un rôle dont les permissions sont incluses dans les siennes."""
    return _role_permissions(_db(actor), role_id) <= permissions_of(actor)


def can_define_role(actor: User, role: Role | None, perms: set[str]) -> bool:
    """role.manage, permissions ⊆ siennes, et pas d'édition de son propre rôle (sauf tout-puissant)."""
    mine = permissions_of(actor)
    if not has(actor, "role.manage") or not perms <= mine:
        return False
    if role is not None and not _role_permissions(_db(actor), role.id) <= mine:
        return False  # on ne touche pas à un rôle plus privilégié que soi
    if role is not None and role.id == actor.role_id:
        return holds_all_permissions(actor)
    return True


def can_grant_to_self(actor: User, *, user_id: int | None = None,
                      team_id: int | None = None) -> bool:
    """team.manage : pas d'auto-ajout à une équipe ni de périmètre pour soi, sauf tout-puissant."""
    if holds_all_permissions(actor):
        return True
    if user_id == actor.id:
        return False
    return team_id is None or team_id not in team_ids_of(actor)


def can_update_team(actor: User, team: Team, changes: dict) -> bool:
    """team.manage ; un membre de l'équipe ne peut pas élargir les droits de sa propre équipe."""
    if not has(actor, "team.manage"):
        return False
    if holds_all_permissions(actor) or team.id not in team_ids_of(actor):
        return True
    teams = _teams_of(actor)

    def effective(override: dict) -> tuple[float, bool]:
        ttls, perm = [actor.ttl_max_days], bool(actor.can_permanent)
        for t in teams:
            v = {"ttl_max_days": t.ttl_max_days, "can_permanent": t.can_permanent}
            if t.id == team.id:
                v.update({k: c for k, c in override.items() if k in v})
            ttls.append(v["ttl_max_days"])
            perm = perm or bool(v["can_permanent"])
        known = [x for x in ttls if x is not None]
        return (max(known) if known else float("inf")), perm

    before_ttl, before_perm = effective({})
    after_ttl, after_perm = effective(changes)
    return not (after_ttl > before_ttl or (after_perm and not before_perm))


def is_last_admin_account(db: DbSession, user: User) -> bool:
    """Dernier compte d'état « active » portant les permissions Admin (même expiré)."""
    admin_role = db.execute(select(Role).filter_by(name=ADMIN_ROLE)).scalar_one_or_none()
    if admin_role is None:
        return False
    required = _role_permissions(db, admin_role.id)
    holders = [u.id for u in db.scalars(select(User).where(User.state == "active"))
               if required and required <= _role_permissions(db, u.role_id)]
    return holders == [user.id]
