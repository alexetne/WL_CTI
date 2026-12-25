"""Digest quotidien des administrateurs."""
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import mailer, policy
from app.audit import Actions
from app.config import Settings
from app.models import AuditLog
from app.timeutil import utcnow

MAX_LINES = 20

GROUPS: tuple[tuple[str, str], ...] = (
    (Actions.ENTRY_ADDED, "Entrées ajoutées"),
    (Actions.ENTRY_REMOVED, "Entrées retirées"),
    (Actions.ENTRY_ESCALATED, "Entrées escaladées"),
    (Actions.USER_SUSPENDED, "Comptes suspendus"),
    (Actions.FILE_BLOCKED, "Écritures du fichier bloquées"),
)


def build_and_queue(db: Session, settings: Settings | None = None) -> bool:
    """Met en file un digest par admin actif (24 h d'audit) et commite. False si rien à signaler.

    Appeler avec une session propre : le chemin « rien à signaler » fait db.rollback()."""
    since = utcnow() - timedelta(hours=24)
    rows = db.scalars(select(AuditLog).where(AuditLog.ts >= since,
                                             AuditLog.action.in_([a for a, _ in GROUPS]))
                      .order_by(AuditLog.ts, AuditLog.id)).all()
    groups = []
    for action, label in GROUPS:
        lines = [f"{r.target or '-'} ({r.actor_label})" for r in rows if r.action == action]
        if lines:
            groups.append({"label": label, "count": len(lines), "lines": lines[:MAX_LINES],
                           "more": max(0, len(lines) - MAX_LINES)})
    admins = [u.email for u in policy.active_admins(db)]
    if not groups or not admins:
        db.rollback()
        return False
    mailer.queue(db, admins, "admin_digest", groups=groups)
    db.commit()
    return True
