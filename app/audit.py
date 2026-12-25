import json
import logging
import threading

from sqlalchemy import event, inspect

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuditLog, User
from app.timeutil import utcnow

_PENDING = "audit_pending"
_lock = threading.Lock()
logger = logging.getLogger("app.audit")


class Actions:
    # auth
    AUTH_LOGIN = "auth.login"
    AUTH_LOGIN_FAILED = "auth.login_failed"
    AUTH_LOGOUT = "auth.logout"
    AUTH_LOCKED = "auth.locked"
    AUTH_PASSWORD_CHANGED = "auth.password_changed"
    AUTH_PASSWORD_RESET_REQUESTED = "auth.password_reset_requested"
    AUTH_PASSWORD_RESET = "auth.password_reset"
    AUTH_PASSWORD_RESET_BY_ADMIN = "auth.password_reset_by_admin"
    # utilisateurs
    USER_CREATED = "user.created"
    USER_UPDATED = "user.updated"
    USER_ROLE_CHANGED = "user.role_changed"
    USER_SUSPENDED = "user.suspended"
    USER_REACTIVATED = "user.reactivated"
    USER_DISABLED = "user.disabled"
    USER_UNLOCKED = "user.unlocked"
    USER_REVIEWED = "user.reviewed"
    USER_REVIEW_DUE = "user.review_due"
    USER_SESSIONS_REVOKED = "user.sessions_revoked"
    USER_SESSION_REVOKED = "user.session_revoked"  # l'utilisateur révoque une de ses sessions
    # équipes et rôles
    TEAM_CREATED = "team.created"
    TEAM_UPDATED = "team.updated"
    TEAM_MEMBER_ADDED = "team.member_added"
    TEAM_MEMBER_REMOVED = "team.member_removed"
    SCOPE_ADDED = "scope.added"
    SCOPE_REMOVED = "scope.removed"
    ROLE_CREATED = "role.created"
    ROLE_UPDATED = "role.updated"
    # entrées
    ENTRY_ADDED = "entry.added"
    ENTRY_DUPLICATE = "entry.duplicate"
    ENTRY_INVALID = "entry.invalid"
    ENTRY_DENIED = "entry.denied"
    ENTRY_EXTENDED = "entry.extended"
    ENTRY_REVIEWED = "entry.reviewed"
    ENTRY_REMOVED = "entry.removed"
    ENTRY_EXPIRED = "entry.expired"
    ENTRY_REVIEW_DUE = "entry.review_due"
    ENTRY_ESCALATED = "entry.escalated"
    ENTRY_EXPIRY_NOTICE = "entry.expiry_notice"
    # fichier et système
    FILE_WRITTEN = "file.written"
    FILE_WRITE_FAILED = "file.write_failed"
    FILE_BLOCKED = "file.blocked"
    FILE_FORCE_OVERWRITE = "file.force_overwrite"
    MAIL_SENT = "mail.sent"
    MAIL_FAILED = "mail.failed"
    SYSTEM_STARTED = "system.started"
    SYSTEM_BACKUP = "system.backup"


def log_event(db, *, actor: User | None, action: str, target: str = "",
              details: dict | None = None, ip: str | None = None) -> AuditLog:
    """Ajoute une ligne d'audit à la session (sans commit).

    Le JSONL est écrit après le commit de la session (listener after_commit)."""
    label = actor.email if actor is not None else "système"
    payload = json.dumps(details, ensure_ascii=False) if details else None
    row = AuditLog(
        ts=utcnow(),
        actor_id=actor.id if actor is not None else None,
        actor_label=label,
        action=action,
        target=target,
        details=payload,
        source_ip=ip,
    )
    db.add(row)
    line = {
        "ts": row.ts.isoformat(timespec="seconds") + "Z",
        "actor": label,
        "action": action,
        "target": target,
        "details": details or {},
        "ip": ip,
    }
    db.info.setdefault(_PENDING, []).append((row, json.dumps(line, ensure_ascii=False)))
    return row


@event.listens_for(SessionLocal, "after_commit")
def _flush_jsonl(session) -> None:
    # after_commit se déclenche aussi à la libération d'un savepoint : on
    # n'écrit qu'au commit de la transaction la plus externe.
    if session.get_nested_transaction() is not None:
        return
    pending = session.info.pop(_PENDING, None)
    if not pending:
        return
    # seules les lignes réellement persistées (hors savepoints annulés)
    lines = [line for row, line in pending if inspect(row).persistent]
    if not lines:
        return
    try:
        log_dir = get_settings().log_dir
        log_dir.mkdir(parents=True, exist_ok=True)
        with _lock:
            with open(log_dir / "audit.jsonl", "a", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
    except OSError:
        logger.error("écriture du JSONL d'audit impossible (%d ligne(s) perdue(s))",
                     len(lines), exc_info=True)


@event.listens_for(SessionLocal, "after_soft_rollback")
def _discard_jsonl(session, previous_transaction) -> None:
    # savepoint annulé : on garde les lignes antérieures (filtrées au commit)
    if previous_transaction.parent is None:
        session.info.pop(_PENDING, None)
