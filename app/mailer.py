"""Mails : file d'attente (outbox), gabarits, envoi SMTP avec reprises.

Un échec d'envoi ne bloque jamais une action : `queue` n'ajoute que des lignes à la session de
l'appelant et n'élève jamais d'erreur ; l'envoi se fait à part, par `send_pending`."""
import logging
import re
import smtplib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import policy
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.models import AppState, MailOutbox
from app.timeutil import utcnow

logger = logging.getLogger("app.mailer")

MAX_ATTEMPTS = 10
SMTP_TIMEOUT = 10
ALERT_INTERVAL = timedelta(hours=1)
_ERROR_MAX = 500

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates" / "mail"),
    autoescape=False,  # mails texte
    undefined=StrictUndefined,
    keep_trailing_newline=True,
)

_LINE_BREAKS = re.compile(r"[\r\n\u2028\u2029\x0b\x0c\x85]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

Transport = Callable[[EmailMessage], None]


def _render(template: str, ctx: dict) -> tuple[str, str]:
    text = _env.get_template(f"{template}.txt").render(**ctx)
    subject, _, body = text.partition("\n")
    subject = _LINE_BREAKS.sub(" ", subject).strip()
    if not subject:
        raise ValueError(f"gabarit {template} sans sujet")
    return subject, body.strip("\n") + "\n"


def queue(db: Session, to: list[str], template: str, **ctx) -> None:
    """Ajoute un mail par destinataire à la session de l'appelant. Ne commite pas, ne lève pas.

    Les destinataires contenant un caractère de contrôle sont écartés (journalisés)."""
    try:
        ctx.setdefault("base_url", get_settings().app_base_url.rstrip("/"))
        subject, body = _render(template, ctx)
        seen: set[str] = set()
        for addr in to:
            addr = (addr or "").strip()
            if _CONTROL.search(addr):
                logger.warning("destinataire ignoré (caractère de contrôle) : %r", addr)
                continue
            if not addr or addr.lower() in seen:
                continue
            seen.add(addr.lower())
            db.add(MailOutbox(to_addr=addr.lower(), subject=subject, body=body))
    except Exception:
        logger.exception("mail %r non mis en file", template)


# ------------------------------------------------------------------- état

def _set(db: Session, key: str, value: str | None) -> None:
    row = db.get(AppState, key)
    if row is None:
        db.add(AppState(key=key, value=value))
    else:
        row.value = value


def _get(db: Session, key: str) -> str | None:
    row = db.get(AppState, key)
    return row.value if row is not None else None


# ------------------------------------------------------------------- envoi

def _smtp_transport(settings: Settings) -> Transport:
    def send(msg: EmailMessage) -> None:
        mode = settings.smtp_tls
        factory = smtplib.SMTP_SSL if mode == "ssl" else smtplib.SMTP
        with factory(settings.smtp_host, settings.smtp_port, timeout=SMTP_TIMEOUT) as smtp:
            if mode == "starttls":
                smtp.starttls()
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
    return send


@dataclass(frozen=True)
class _Snapshot:
    id: int
    to_addr: str
    subject: str
    body: str
    attempts: int


def _due(row: MailOutbox, now: datetime) -> bool:
    if row.last_attempt_at is None:
        return True
    return now >= row.last_attempt_at + timedelta(minutes=2 ** row.attempts)


def _short(exc: BaseException) -> str:
    return (f"{type(exc).__name__}: {exc}")[:_ERROR_MAX]


def send_pending(db: Session, settings: Settings, transport: Transport | None = None) -> int:
    """Envoie les mails dus et renvoie leur nombre. Aucune transaction n'est ouverte pendant
    l'échange SMTP : lecture puis fin de transaction, envoi, puis une courte transaction par mail.

    Livraison au moins une fois : si le processus s'arrête entre l'envoi et l'enregistrement,
    le mail sera renvoyé."""
    if db.in_transaction():
        raise RuntimeError("send_pending() doit être appelé sans transaction ouverte")

    if not settings.smtp_host:
        _set(db, "mail.last_error", "SMTP non configuré")
        db.commit()
        return 0

    now = utcnow()
    rows = db.scalars(select(MailOutbox).where(MailOutbox.sent_at.is_(None),
                                               MailOutbox.attempts < MAX_ATTEMPTS)
                      .order_by(MailOutbox.id)).all()
    snapshots = [_Snapshot(r.id, r.to_addr, r.subject, r.body, r.attempts)
                 for r in rows if _due(r, now)]
    db.rollback()  # libère le verrou d'écriture avant tout échange réseau

    send = transport or _smtp_transport(settings)
    sent = 0
    for snap in snapshots:
        error: BaseException | None = None
        try:
            msg = EmailMessage()
            msg["From"] = settings.mail_from
            msg["To"] = snap.to_addr
            msg["Subject"] = snap.subject
            msg.set_content(snap.body)
            send(msg)
        except Exception as e:  # noqa: BLE001 : tout échec d'envoi est réessayé
            error = e
        _record(db, snap, error)
        if error is None:
            sent += 1
    return sent


def _record(db: Session, snap: _Snapshot, error: BaseException | None) -> None:
    try:
        row = db.get(MailOutbox, snap.id)
        if row is None:
            return
        now = utcnow()
        row.attempts = snap.attempts + 1
        row.last_attempt_at = now
        if error is None:
            row.sent_at = now
            row.last_error = None
            _set(db, "mail.last_ok_at", now.isoformat())
            _set(db, "mail.last_error", "")
            log_event(db, actor=None, action=Actions.MAIL_SENT, target=snap.to_addr,
                      details={"subject": snap.subject})
        else:
            msg = _short(error)
            row.last_error = msg
            _set(db, "mail.last_error", msg)
            if row.attempts >= MAX_ATTEMPTS:
                log_event(db, actor=None, action=Actions.MAIL_FAILED, target=snap.to_addr,
                          details={"subject": snap.subject, "attempts": row.attempts,
                                   "error": msg})
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("résultat d'envoi non enregistré (mail %s)", snap.id)


# ------------------------------------------------------------------- alertes

def _admin_emails(db: Session) -> list[str]:
    return [u.email for u in policy.active_admins(db)]


def _alert_admins(db: Session, state_key: str, template: str, **ctx) -> None:
    """Au plus un mail par heure et par type d'alerte. Met en file et commite, sans envoyer.

    Appeler avec une session propre : les chemins sans effet ou en erreur font db.rollback()."""
    try:
        last = _get(db, state_key)
        if last:
            try:
                if utcnow() - datetime.fromisoformat(last) < ALERT_INTERVAL:
                    return
            except ValueError:
                pass
        admins = _admin_emails(db)
        if not admins:
            return
        queue(db, admins, template, **ctx)
        _set(db, state_key, utcnow().isoformat())
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("alerte %r non mise en file", template)


def alert_file_failure(db: Session, settings: Settings | None, error: str) -> None:
    _alert_admins(db, "mail.file_alert_at", "file_failure", error=error)


def alert_file_blocked(db: Session, settings: Settings | None, extra_count: int) -> None:
    _alert_admins(db, "mail.file_blocked_alert_at", "file_blocked", extra_count=extra_count)
