"""Tâches planifiées. Chaque tâche ouvre ses propres sessions, en transactions courtes
(la base est en BEGIN IMMEDIATE : toute lecture tient le verrou), et n'élève jamais d'exception."""
import logging
from collections.abc import Callable
from datetime import datetime, timedelta

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app import backup, exporter, mailer, policy
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.db import SessionLocal, session_scope
from app.models import AppState, Entry, User
from app.services import digest, entries, users
from app.timeutil import to_local, utcnow

logger = logging.getLogger("app.jobs")

_FMT = "%d/%m/%Y %H:%M"


def _safe(fn: Callable[[], object]) -> None:
    try:
        fn()
    except Exception:
        logger.exception("échec de la tâche %s", getattr(fn, "__name__", fn))


def _fmt(dt) -> str:
    return to_local(dt).strftime(_FMT)


def _warn_no_recipient(what: str, target) -> None:
    logger.warning("aucun destinataire actif pour %s (%s) : nouvel essai au prochain passage",
                   what, target)


def _recipients_for_author(db, entry: Entry) -> list[str]:
    author = db.get(User, entry.author_id)
    if author is not None and policy.is_active(author):
        return [author.email]
    return [u.email for u in policy.entry_responsibles(db, entry)]


# ------------------------------------------------------------------ fichier

def run_reconcile() -> None:
    def step():
        settings = get_settings()
        db = SessionLocal()
        try:
            result = exporter.reconcile(db, settings, on_failure=mailer.alert_file_failure)
            if result.status == "blocked":
                db.rollback()
                extra = exporter.get_state(db).get("file.blocked_extra_count") or 0
                db.rollback()
                mailer.alert_file_blocked(db, settings, extra)
        finally:
            db.close()
    _safe(step)


def run_every_5min() -> None:
    def expire():
        db = SessionLocal()
        try:
            entries.expire_due(db, get_settings())
        finally:
            db.close()
    _safe(expire)
    run_reconcile()


# ------------------------------------------------------------------- horaire

def _notify_expiry(settings: Settings) -> None:
    with session_scope() as db:
        due = entries.due_expiry_notices(db, settings)
    for e in due:
        def one(entry_id=e.id):
            with session_scope() as db:
                entry = db.get(Entry, entry_id)
                if entry is None or entry.expiry_notified_at is not None:
                    return
                to = _recipients_for_author(db, entry)
                if not to:
                    return _warn_no_recipient("l'avis d'expiration", entry.value)
                mailer.queue(db, to, "expiry_notice",
                             value=entry.value, date=_fmt(entry.expires_at), entry_id=entry.id)
                entry.expiry_notified_at = utcnow()
                log_event(db, actor=None, action=Actions.ENTRY_EXPIRY_NOTICE,
                          target=entry.value, details={"id": entry.id})
        _safe(one)


def _notify_reviews(settings: Settings) -> None:
    with session_scope() as db:
        due = entries.due_reviews(db)
    for e in due:
        def one(entry_id=e.id):
            with session_scope() as db:
                entry = db.get(Entry, entry_id)
                if entry is None or entry.review_notified_at is not None:
                    return
                deadline = entry.next_review_at + timedelta(days=settings.review_grace_days)
                to = _recipients_for_author(db, entry)
                if not to:
                    return _warn_no_recipient("la revue d'entrée", entry.value)
                mailer.queue(db, to, "entry_review_due",
                             value=entry.value, deadline=_fmt(deadline), entry_id=entry.id)
                entry.review_notified_at = utcnow()
                log_event(db, actor=None, action=Actions.ENTRY_REVIEW_DUE,
                          target=entry.value, details={"id": entry.id})
        _safe(one)


def _notify_escalations(settings: Settings) -> None:
    with session_scope() as db:
        due = entries.due_escalations(db, settings)
    for e in due:
        def one(entry_id=e.id):
            with session_scope() as db:
                entry = db.get(Entry, entry_id)
                if entry is None or entry.escalated:
                    return
                author = db.get(User, entry.author_id)
                to = [u.email for u in policy.escalation_recipients(db, entry)]
                if not to:
                    return _warn_no_recipient("l'escalade", entry.value)
                mailer.queue(db, to, "entry_escalated", value=entry.value, entry_id=entry.id,
                             author=author.email if author else "?")
                entry.escalated = True
                log_event(db, actor=None, action=Actions.ENTRY_ESCALATED,
                          target=entry.value, details={"id": entry.id})
        _safe(one)


def _notify_user_reviews(settings: Settings) -> None:
    db = SessionLocal()
    try:
        dues = users.users_review_due(db)
    finally:
        db.close()
    for due in dues:
        def one(due=due):
            with session_scope() as db:
                user = db.get(User, due.user_id)
                if user is None or user.next_review_at is None:
                    return
                cycle = user.next_review_at.isoformat()
                key = f"user_review_notified:{user.id}"
                row = db.get(AppState, key)
                done = row.value if row is not None else None
                relance_at = user.next_review_at + timedelta(
                    days=max(1, settings.user_review_grace_days // 2))
                if done == f"{cycle}|relance":
                    return
                if done == f"{cycle}|open":
                    if utcnow() < relance_at:
                        return
                    stage = "relance"
                else:
                    stage = "open"
                if not due.reviewer_emails:
                    return _warn_no_recipient("la revue de compte", due.email)
                deadline = user.next_review_at + timedelta(days=settings.user_review_grace_days)
                mailer.queue(db, list(due.reviewer_emails), "user_review_due",
                             user_email=due.email, user_name=due.name, deadline=_fmt(deadline),
                             relance=stage == "relance")
                value = f"{cycle}|{stage}"
                if row is None:
                    db.add(AppState(key=key, value=value))
                else:
                    row.value = value
                log_event(db, actor=None, action=Actions.USER_REVIEW_DUE, target=due.email,
                          details={"id": due.user_id, "stage": stage})
        _safe(one)


def _service(fn, *args) -> None:
    def call():
        db = SessionLocal()
        try:
            fn(db, *args)
        finally:
            db.close()
    call.__name__ = fn.__name__
    _safe(call)


def run_hourly() -> None:
    settings = get_settings()
    _safe(lambda: _notify_expiry(settings))
    _safe(lambda: _notify_reviews(settings))
    _safe(lambda: _notify_escalations(settings))
    _safe(lambda: _notify_user_reviews(settings))
    _service(users.suspend_overdue_reviews, settings)
    _service(users.suspend_inactive, settings)
    _service(users.suspend_expired_accounts)


# ------------------------------------------------------------------ le reste

def run_mail() -> None:
    def step():
        db = SessionLocal()
        try:
            mailer.send_pending(db, get_settings())
        finally:
            db.close()
    _safe(step)


def run_daily_backup() -> None:
    _safe(lambda: backup.run(get_settings()))


def run_daily_digest() -> None:
    def step():
        db = SessionLocal()
        try:
            digest.build_and_queue(db, get_settings())
        finally:
            db.close()
    _safe(step)


def build_scheduler(settings: Settings) -> BackgroundScheduler:
    sched = BackgroundScheduler(timezone=settings.tz)
    opts = dict(max_instances=1, coalesce=True, misfire_grace_time=3600)
    sched.add_job(run_every_5min, IntervalTrigger(minutes=5), id="every_5min", **opts)
    sched.add_job(run_hourly, IntervalTrigger(hours=1), id="hourly", **opts)
    sched.add_job(run_mail, IntervalTrigger(minutes=1), id="mail", **opts)
    sched.add_job(run_daily_backup, CronTrigger(hour=1, minute=30, timezone=settings.tz),
                  id="backup", **opts)
    sched.add_job(run_daily_digest, CronTrigger(hour=8, minute=0, timezone=settings.tz),
                  id="digest", **opts)
    return sched


def next_runs(scheduler: BackgroundScheduler | None) -> dict[str, datetime | None]:
    """Prochaine exécution de chaque tâche (page État) ; vide sans planificateur."""
    if scheduler is None:
        return {}
    return {j.id: getattr(j, "next_run_time", None) for j in scheduler.get_jobs()}
