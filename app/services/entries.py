"""Service des entrées : ajout, TTL, revue, retrait, expiration, à traiter."""
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Literal

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import exporter, netutil, policy
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.models import Entry, Team, User
from app.netutil import Warn
from app.timeutil import end_of_day_local, to_local, utcnow

Status = Literal["added", "duplicate", "invalid", "denied"]
logger = logging.getLogger("app.entries")


@dataclass
class LineResult:
    raw: str
    value: str | None
    status: Status
    warnings: list[Warn] = field(default_factory=list)
    message: str = ""
    existing: Entry | None = None


@dataclass
class _Plan:
    result: LineResult
    network: netutil.Network | None = None


def _active_values(db: Session) -> list[str]:
    return [v for (v,) in db.query(Entry.value).filter(Entry.status == "active")]


def _active_entry(db: Session, value: str) -> Entry | None:
    return db.scalars(select(Entry).where(Entry.value == value, Entry.status == "active")).first()


def _duplicate_message(db: Session, existing: Entry | None) -> str:
    if existing is None:
        return "Déjà présent."
    author = db.get(User, existing.author_id)
    who = author.email if author is not None else "inconnu"
    return f"Déjà présent, ajouté par {who} le {to_local(existing.created_at):%d/%m/%Y}."


def _global_denial(db: Session, user: User, kind: str, team_id: int | None,
                   until: date | None, now: datetime) -> tuple[str | None, int | None, datetime | None, int | None]:
    """(refus commun à toutes les lignes, équipe retenue, expiration, durée en jours)."""
    expires_at = None
    ttl_days = None
    if kind == "temp" and until is not None:
        expires_at = end_of_day_local(until)
        if expires_at <= now:
            return "La date choisie est déjà passée.", None, None, None
        ttl_days = max(1, (until - to_local(now).date()).days)
    if team_id is None:
        teams = policy.team_ids_of(user)
        if not teams:
            return ("Vous n'appartenez à aucune équipe : indiquez une équipe pour ajouter une entrée.",
                    None, expires_at, ttl_days)
        team_id = teams[0]
    elif db.get(Team, team_id) is None:
        return "Équipe inconnue.", None, expires_at, ttl_days
    elif not policy.can_use_team(user, team_id):
        return "Vous ne faites pas partie de cette équipe.", None, expires_at, ttl_days
    return None, team_id, expires_at, ttl_days


def _plan(db: Session, user: User, text: str, *, kind: str, ttl_days: int | None,
          until: date | None, team_id: int | None, settings: Settings):
    now = utcnow()
    denial, team_id, expires_at, until_ttl = _global_denial(db, user, kind, team_id, until, now)
    if until_ttl is not None:
        ttl_days = until_ttl
    parsed = netutil.parse_batch(text, _active_values(db), settings.warn_prefix_v4,
                                 settings.warn_prefix_v6)
    plans: list[_Plan] = []
    for p in parsed:
        if p.status == "invalid":
            plans.append(_Plan(LineResult(p.raw, None, "invalid", [], f"Format invalide : {p.raw}")))
            continue
        reason = denial
        if reason is None:
            decision = policy.check_add(user, p.network, kind, ttl_days)
            reason = None if decision.allowed else decision.reason
        if reason is not None:
            plans.append(_Plan(LineResult(p.raw, p.value, "denied", [], reason)))
        elif p.status == "duplicate":
            existing = _active_entry(db, p.value)
            if existing is None:
                plans.append(_Plan(LineResult(p.raw, p.value, "duplicate", [],
                                              "Doublon dans la saisie.")))
            else:
                plans.append(_Plan(LineResult(p.raw, p.value, "duplicate", [],
                                              _duplicate_message(db, existing), existing)))
        else:
            plans.append(_Plan(LineResult(p.raw, p.value, "added", p.warnings,
                                          "Ajouté." if not p.warnings else
                                          "Ajouté avec avertissement : "
                                          + " ".join(w.message for w in p.warnings)), p.network))
    return plans, team_id, expires_at, ttl_days, now


def preview(db: Session, user: User, text: str, *, kind: str, ttl_days: int | None,
            until: date | None = None, team_id: int | None = None,
            settings: Settings | None = None) -> list[LineResult]:
    """Statut que donnerait l'ajout, sans aucune écriture."""
    settings = settings or get_settings()
    plans, *_ = _plan(db, user, text, kind=kind, ttl_days=ttl_days, until=until,
                      team_id=team_id, settings=settings)
    return [p.result for p in plans]


def add_entries(db: Session, user: User, text: str, *, kind: str, ttl_days: int | None,
                until: date | None, team_id: int | None, reason: str, ip: str | None,
                settings: Settings | None = None) -> list[LineResult]:
    settings = settings or get_settings()
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Justification obligatoire")
    plans, team_id, expires_at, ttl_days, now = _plan(
        db, user, text, kind=kind, ttl_days=ttl_days, until=until, team_id=team_id,
        settings=settings)
    team = db.get(Team, team_id) if team_id is not None else None
    added = 0
    for plan in plans:
        r = plan.result
        if r.status == "added":
            entry = Entry(
                value=r.value, ip_version=plan.network.version, author_id=user.id,
                team_id=team_id, reason=reason, kind=kind,
                ttl_days=ttl_days if kind == "temp" else None, created_at=now,
                expires_at=expires_at if kind == "temp" else None,
            )
            if kind == "temp" and expires_at is None:
                entry.expires_at = now + timedelta(days=ttl_days)
            if kind == "perm":
                entry.next_review_at = now + timedelta(days=settings.review_interval_days)
            try:
                with db.begin_nested():
                    db.add(entry)
                    db.flush()
            except IntegrityError:
                existing = _active_entry(db, r.value)
                if existing is None:
                    raise  # pas une collision d'unicité : ne rien masquer
                r.status, r.existing, r.warnings = "duplicate", existing, []
                r.message = _duplicate_message(db, existing)
            else:
                added += 1
                log_event(db, actor=user, action=Actions.ENTRY_ADDED, target=r.value, ip=ip,
                          details={"id": entry.id, "value": r.value, "kind": kind,
                                   "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
                                   "team": team.name if team else None,
                                   "warnings": [w.code for w in r.warnings]})
                continue
        if r.status == "duplicate":
            author = db.get(User, r.existing.author_id) if r.existing else None
            details = {"existing_id": r.existing.id if r.existing else None,
                       "existing_author": author.email if author else None}
            if r.existing is None:
                details["in_batch"] = True
            log_event(db, actor=user, action=Actions.ENTRY_DUPLICATE, target=r.value, ip=ip,
                      details=details)
        elif r.status == "invalid":
            log_event(db, actor=user, action=Actions.ENTRY_INVALID, target=r.raw, ip=ip,
                      details={"raw": r.raw})
        elif r.status == "denied":
            log_event(db, actor=user, action=Actions.ENTRY_DENIED, target=r.value, ip=ip,
                      details={"reason": r.message})
    db.commit()
    if added:
        exporter.reconcile(db, settings)
    return [p.result for p in plans]


def extend(db: Session, user: User, entry: Entry, *, ttl_days: int | None = None,
           ip: str | None = None, settings: Settings | None = None) -> Entry:
    settings = settings or get_settings()
    if entry.kind != "temp":
        raise ValueError("Seule une entrée temporaire peut être prolongée.")
    if entry.status != "active":
        raise ValueError("L'entrée n'est plus active.")
    if not policy.can_manage_entry(user, entry):
        raise PermissionError("Vous n'avez pas le droit de gérer cette entrée.")
    ttl = entry.ttl_days if ttl_days is None else ttl_days
    decision = policy.check_add(user, ipaddress.ip_network(entry.value, strict=False), "temp", ttl)
    if not decision.allowed:
        raise PermissionError(decision.reason)
    now = utcnow()
    old = entry.expires_at
    entry.ttl_days = ttl
    entry.expires_at = now + timedelta(days=ttl)
    entry.expiry_notified_at = None
    log_event(db, actor=user, action=Actions.ENTRY_EXTENDED, target=entry.value, ip=ip,
              details={"id": entry.id, "ttl_days": ttl,
                       "old_expires_at": old.isoformat() if old else None,
                       "expires_at": entry.expires_at.isoformat()})
    db.commit()
    exporter.reconcile(db, settings)
    return entry


def confirm_review(db: Session, user: User, entry: Entry, ip: str | None = None,
                   settings: Settings | None = None) -> Entry:
    settings = settings or get_settings()
    if entry.kind != "perm":
        raise ValueError("Seule une entrée permanente fait l'objet d'une revue.")
    if entry.status != "active":
        raise ValueError("L'entrée n'est plus active.")
    if not policy.can_confirm_review(user, entry):
        raise PermissionError("Vous n'avez pas le droit de confirmer cette entrée.")
    now = utcnow()
    entry.next_review_at = now + timedelta(days=settings.review_interval_days)
    entry.last_reviewed_at = now
    entry.last_reviewed_by_id = user.id
    entry.escalated = False
    entry.review_notified_at = None
    log_event(db, actor=user, action=Actions.ENTRY_REVIEWED, target=entry.value, ip=ip,
              details={"id": entry.id, "next_review_at": entry.next_review_at.isoformat()})
    db.commit()
    return entry


def remove(db: Session, user: User, entry: Entry, reason: str, ip: str | None = None,
           settings: Settings | None = None) -> Entry:
    settings = settings or get_settings()
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Motif obligatoire")
    if entry.status != "active":
        raise ValueError("L'entrée n'est plus active.")
    if not policy.can_manage_entry(user, entry):
        raise PermissionError("Vous n'avez pas le droit de gérer cette entrée.")
    entry.status = "removed"
    entry.removed_at = utcnow()
    entry.removed_by_id = user.id
    entry.removal_reason = reason
    log_event(db, actor=user, action=Actions.ENTRY_REMOVED, target=entry.value, ip=ip,
              details={"id": entry.id, "reason": reason})
    db.commit()
    exporter.reconcile(db, settings)
    return entry


# --- tâches planifiées (actor=None) ---

def expire_due(db: Session, settings: Settings | None = None) -> int:
    settings = settings or get_settings()
    now = utcnow()
    due = db.scalars(select(Entry).where(
        Entry.status == "active", Entry.kind == "temp", Entry.expires_at <= now)).all()
    count = 0
    for entry in due:
        try:
            with db.begin_nested():
                entry.status = "expired"
                log_event(db, actor=None, action=Actions.ENTRY_EXPIRED, target=entry.value,
                          details={"id": entry.id})
            count += 1
        except Exception:
            logger.exception("expiration impossible pour l'entrée %s", entry.id)
    if count:
        db.commit()
        exporter.reconcile(db, settings)
    return count


def due_expiry_notices(db: Session, settings: Settings | None = None) -> list[Entry]:
    settings = settings or get_settings()
    now = utcnow()
    return list(db.scalars(select(Entry).where(
        Entry.status == "active", Entry.kind == "temp",
        Entry.expires_at > now,
        Entry.expires_at <= now + timedelta(days=settings.expiry_notice_days),
        Entry.expiry_notified_at.is_(None)).order_by(Entry.expires_at)))


def due_reviews(db: Session) -> list[Entry]:
    return list(db.scalars(select(Entry).where(
        Entry.status == "active", Entry.kind == "perm",
        Entry.next_review_at <= utcnow(),
        Entry.review_notified_at.is_(None)).order_by(Entry.next_review_at)))


def due_escalations(db: Session, settings: Settings | None = None) -> list[Entry]:
    settings = settings or get_settings()
    cutoff = utcnow() - timedelta(days=settings.review_grace_days)
    return list(db.scalars(select(Entry).where(
        Entry.status == "active", Entry.kind == "perm",
        Entry.next_review_at <= cutoff,
        Entry.escalated.is_(False)).order_by(Entry.next_review_at)))


def todo_for(db: Session, user: User, settings: Settings | None = None) -> dict:
    settings = settings or get_settings()
    now = utcnow()
    rights = policy.rights_of(user)  # une fois : évite des requêtes par entrée
    mine = Entry.author_id == user.id
    if "entry.manage_team" in rights.perms and rights.team_ids:
        mine = mine | Entry.team_id.in_(sorted(rights.team_ids))
    expiring = list(db.scalars(select(Entry).where(
        Entry.status == "active", Entry.kind == "temp",
        Entry.expires_at <= now + timedelta(days=settings.expiry_notice_days), mine
    ).order_by(Entry.expires_at)))
    due = db.scalars(select(Entry).where(
        Entry.status == "active", Entry.kind == "perm",
        Entry.next_review_at <= now).order_by(Entry.next_review_at)).all()
    reviews = [e for e in due if policy.can_confirm_review(user, e, rights)]
    escalated = db.scalars(select(Entry).where(
        Entry.status == "active", Entry.escalated.is_(True)).order_by(Entry.id)).all()
    escalations = [e for e in escalated
                   if user.id in {u.id for u in policy.entry_responsibles(db, e)}]
    return {"expiring": expiring, "reviews": reviews, "escalations": escalations,
            "count": len(expiring) + len(reviews) + len(escalations)}
