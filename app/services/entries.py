"""Service des entrées : ajout, TTL, revue, retrait, expiration, à traiter."""
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Literal, NoReturn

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


MAX_LINES = 5000


@dataclass(frozen=True)
class Existing:
    """Instantané d'une entrée active (aucun objet ORM ne sort de la lecture)."""
    id: int
    author_id: int
    author: str
    created_at: datetime


@dataclass
class LineResult:
    raw: str
    value: str | None
    status: Status
    warnings: list[Warn] = field(default_factory=list)
    message: str = ""
    existing: Existing | None = None


@dataclass
class _Plan:
    result: LineResult
    network: netutil.Network | None = None


@dataclass
class _Context:
    """Ce que l'aperçu et l'ajout lisent en base, en une courte transaction."""
    active: dict[str, Existing]
    rights: policy.AddRights
    team_id: int | None
    team_name: str | None
    denial: str | None


def _active_index(db: Session) -> dict[str, Existing]:
    rows = db.execute(select(Entry.value, Entry.id, Entry.author_id, User.email, Entry.created_at)
                      .outerjoin(User, User.id == Entry.author_id)
                      .where(Entry.status == "active"))
    return {v: Existing(i, a, email or "inconnu", c) for v, i, a, email, c in rows}


def _snapshot(db: Session, entry: Entry) -> Existing:
    author = db.get(User, entry.author_id)
    return Existing(entry.id, entry.author_id, author.email if author else "inconnu",
                    entry.created_at)


def _active_entry(db: Session, value: str) -> Entry | None:
    return db.scalars(select(Entry).where(Entry.value == value, Entry.status == "active")).first()


def _duplicate_message(existing: Existing | None) -> str:
    if existing is None:
        return "Déjà présent."
    return (f"Déjà présent, ajouté par {existing.author} le "
            f"{to_local(existing.created_at):%d/%m/%Y}.")


def _count_lines(text: str) -> None:
    n = sum(1 for line in text.splitlines() if line.strip())
    if n > MAX_LINES:
        raise ValueError(f"Trop de lignes : {MAX_LINES} au maximum par saisie ({n} reçues). "
                         "Découpez la liste en plusieurs ajouts.")


def _read_context(db: Session, user: User, team_id: int | None) -> _Context:
    """Une seule courte lecture (BEGIN IMMEDIATE : elle tient le verrou d'écriture), puis
    fin de transaction : l'analyse du collage se fait ensuite sans verrou."""
    if db.new or db.dirty or db.deleted:
        raise RuntimeError("travail en attente avant appel de service")
    try:
        rights = policy.add_rights(user)
        active = _active_index(db)
        denial, team_name = None, None
        if team_id is None:
            if not rights.team_ids:
                denial = ("Vous n'appartenez à aucune équipe : indiquez une équipe pour "
                          "ajouter une entrée.")
            else:
                team_id = rights.team_ids[0]
        if team_id is not None and denial is None:
            team = db.get(Team, team_id)
            if team is None:
                denial, team_id = "Équipe inconnue.", None
            elif not policy.can_use_team_with(rights, team_id):
                denial, team_id = "Vous ne faites pas partie de cette équipe.", None
            else:
                team_name = team.name
    finally:
        db.commit()  # lecture seule : libère le verrou sans expirer les objets chargés
    return _Context(active, rights, team_id, team_name, denial)


def _plan(db: Session, user: User, text: str, *, kind: str, ttl_days: int | None,
          until: date | None, team_id: int | None, settings: Settings):
    _count_lines(text)
    ctx = _read_context(db, user, team_id)
    now = utcnow()
    denial, expires_at = ctx.denial, None
    if kind == "temp" and until is not None:
        expires_at = end_of_day_local(until)
        if expires_at <= now:
            denial = "La date choisie est déjà passée."
        else:
            ttl_days = max(1, (until - to_local(now).date()).days)
    # hors transaction : analyse et décisions sans aucune requête
    parsed = netutil.parse_batch(text, list(ctx.active), settings.warn_prefix_v4,
                                 settings.warn_prefix_v6)
    plans: list[_Plan] = []
    for p in parsed:
        if p.status == "invalid":
            plans.append(_Plan(LineResult(p.raw, None, "invalid", [], f"Format invalide : {p.raw}")))
            continue
        reason = denial
        if reason is None:
            decision = policy.decide_add(ctx.rights, p.network, kind, ttl_days)
            reason = None if decision.allowed else decision.reason
        if reason is not None:
            plans.append(_Plan(LineResult(p.raw, p.value, "denied", [], reason)))
        elif p.status == "duplicate":
            existing = ctx.active.get(p.value)
            if existing is None:
                plans.append(_Plan(LineResult(p.raw, p.value, "duplicate", [],
                                              "Doublon dans la saisie.")))
            else:
                plans.append(_Plan(LineResult(p.raw, p.value, "duplicate", [],
                                              _duplicate_message(existing), existing)))
        else:
            plans.append(_Plan(LineResult(p.raw, p.value, "added", p.warnings,
                                          "Ajouté." if not p.warnings else
                                          "Ajouté avec avertissement : "
                                          + " ".join(w.message for w in p.warnings)), p.network))
    return plans, ctx, expires_at, ttl_days, now


def preview(db: Session, user: User, text: str, *, kind: str, ttl_days: int | None,
            until: date | None = None, team_id: int | None = None,
            settings: Settings | None = None) -> list[LineResult]:
    """Statut que donnerait l'ajout, sans aucune écriture (et sans transaction ouverte au
    retour)."""
    settings = settings or get_settings()
    plans, *_ = _plan(db, user, text, kind=kind, ttl_days=ttl_days, until=until,
                      team_id=team_id, settings=settings)
    return [p.result for p in plans]


def add_entries(db: Session, user: User, text: str, *, kind: str, ttl_days: int | None,
                until: date | None, team_id: int | None, reason: str, ip: str | None,
                settings: Settings | None = None) -> list[LineResult]:
    """Lecture courte, analyse hors transaction, puis une transaction d'écriture pour les seuls
    ajouts (l'index unique partiel garde contre un doublon concurrent)."""
    settings = settings or get_settings()
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Justification obligatoire")
    plans, ctx, expires_at, ttl_days, now = _plan(
        db, user, text, kind=kind, ttl_days=ttl_days, until=until, team_id=team_id,
        settings=settings)
    team_id = ctx.team_id
    added = 0
    try:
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
                    found = _active_entry(db, r.value)
                    if found is None:
                        raise  # pas une collision d'unicité : ne rien masquer
                    existing = _snapshot(db, found)
                    r.status, r.existing, r.warnings = "duplicate", existing, []
                    r.message = _duplicate_message(existing)
                else:
                    added += 1
                    log_event(db, actor=user, action=Actions.ENTRY_ADDED, target=r.value, ip=ip,
                              details={"id": entry.id, "value": r.value, "kind": kind,
                                       "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
                                       "team": ctx.team_name,
                                       "warnings": [w.code for w in r.warnings]})
                    continue
            if r.status == "duplicate":
                details = {"existing_id": r.existing.id if r.existing else None,
                           "existing_author": r.existing.author if r.existing else None}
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
    except BaseException:
        db.rollback()
        raise
    if added:
        exporter.reconcile(db, settings)
    return [p.result for p in plans]


def _denied(db: Session, user: User, entry: Entry, op: str, reason: str,
            ip: str | None) -> NoReturn:
    """Refus journalisé (entry.denied) et commité avant d'être levé ; rien d'autre de
    l'appelant n'est commité (rollback d'abord)."""
    value, entry_id = entry.value, entry.id
    db.rollback()
    log_event(db, actor=user, action=Actions.ENTRY_DENIED, target=value, ip=ip,
              details={"id": entry_id, "op": op, "reason": reason})
    db.commit()
    raise policy.AccessDenied(reason)


def extend(db: Session, user: User, entry: Entry, *, ttl_days: int | None = None,
           ip: str | None = None, settings: Settings | None = None) -> Entry:
    settings = settings or get_settings()
    if entry.kind != "temp":
        raise ValueError("Seule une entrée temporaire peut être prolongée.")
    if entry.status != "active":
        raise ValueError("L'entrée n'est plus active.")
    if not policy.can_manage_entry(user, entry):
        _denied(db, user, entry, "extend", "Vous n'avez pas le droit de gérer cette entrée.", ip)
    ttl = entry.ttl_days if ttl_days is None else ttl_days
    decision = policy.check_add(user, ipaddress.ip_network(entry.value, strict=False), "temp", ttl)
    if not decision.allowed:
        _denied(db, user, entry, "extend", decision.reason, ip)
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
        _denied(db, user, entry, "review", "Vous n'avez pas le droit de confirmer cette entrée.", ip)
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
        _denied(db, user, entry, "remove", "Vous n'avez pas le droit de gérer cette entrée.", ip)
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
    admin = policy.is_active_admin(db, user) if escalated else False
    escalations = [e for e in escalated if policy.sees_escalation(user, e, rights, admin)]
    return {"expiring": expiring, "reviews": reviews, "escalations": escalations,
            "count": len(expiring) + len(reviews) + len(escalations)}
