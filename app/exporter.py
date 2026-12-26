"""Export du fichier lu par le pare-feu : atomique, jamais écrasé à tort."""
import hashlib
import fcntl
import json
import logging
import os
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.audit import Actions, log_event
from app.config import Settings
from app.models import AppState, Entry, User
from app.netutil import render_file
from app.timeutil import utcnow

logger = logging.getLogger("app.exporter")
_LOCK = threading.Lock()
MAX_EXTRA = 1000
_COMMIT_ATTEMPTS = 3
_JSON_KEYS = {"file.blocked_extra"}
_BOOL_KEYS = {"file.blocked"}
_INT_KEYS = {"file.last_lines", "file.blocked_extra_count"}
_DATE_KEYS = {"file.last_written_at", "mail.last_ok_at", "feed.last_access_at"}
STATE_KEYS = (
    "file.last_hash", "file.last_written_at", "file.last_lines", "file.last_error",
    "file.blocked", "file.blocked_extra", "file.blocked_extra_count", "mail.last_ok_at", "mail.last_error",
    "feed.last_access_at",
)


@dataclass
class ExportResult:
    status: Literal["written", "unchanged", "blocked", "failed"]
    lines: int
    sha256: str
    error: str = ""
    force_logged: bool = False  # file.force_overwrite déjà journalisé par reconcile
    overwritten: int = 0  # lignes inconnues écrasées (écriture forcée)


def _get(db: Session, key: str) -> str | None:
    row = db.get(AppState, key, populate_existing=True)
    return row.value if row is not None else None


def _set(db: Session, key: str, value: str | None) -> None:
    row = db.get(AppState, key)
    if row is None:
        db.add(AppState(key=key, value=value))
    else:
        row.value = value


def active_values(db: Session) -> list[str]:
    return [v for (v,) in db.query(Entry.value).filter(Entry.status == "active")]


def write_atomic(path: Path, content: str) -> None:
    fd = tempfile.NamedTemporaryFile(dir=path.parent, delete=False,
                                     prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(fd.name)
    try:
        with fd:
            fd.write(content.encode("utf-8"))
            fd.flush()
            os.fsync(fd.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    # le fichier est déjà en place : le fsync du dossier est au mieux (certains montages réseau le refusent)
    try:
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as e:
        logger.warning("fsync du dossier %s impossible : %s", path.parent, e)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get_state(db: Session) -> dict:
    out: dict = {}
    for key in STATE_KEYS:
        raw = _get(db, key)
        if raw is None:
            out[key] = None
        elif key in _JSON_KEYS:
            out[key] = json.loads(raw)
        elif key in _BOOL_KEYS:
            out[key] = raw == "true"
        elif key in _INT_KEYS:
            out[key] = int(raw)
        elif key in _DATE_KEYS:
            out[key] = datetime.fromisoformat(raw)
        else:
            out[key] = raw
    return out


def _commit_with_retry(db: Session, apply: Callable[[], None]) -> bool:
    """Courte transaction finale (état + audit), rejouée si la base est momentanément
    verrouillée. False si elle n'a pas pu être enregistrée : le fichier fait foi, le
    prochain passage resynchronise l'état (hash identique -> « unchanged »)."""
    for attempt in range(_COMMIT_ATTEMPTS):
        try:
            apply()
            db.commit()
            return True
        except OperationalError:
            db.rollback()
            if attempt + 1 == _COMMIT_ATTEMPTS:
                logger.exception("état du fichier non enregistré (base verrouillée)")
                return False
            time.sleep(0.2 * (attempt + 1))
    return False


def _fail(db, settings, actor, on_failure, error, lines, sha,
          forced: dict | None = None) -> ExportResult:
    def apply():
        previous = _get(db, "file.last_error")
        _set(db, "file.last_error", error)
        if previous != error:
            log_event(db, actor=actor, action=Actions.FILE_WRITE_FAILED, details={"error": error})
        if forced is not None:
            log_event(db, actor=actor, action=Actions.FILE_FORCE_OVERWRITE,
                      details={**forced, "status": "failed"})
    _commit_with_retry(db, apply)
    if on_failure is not None:
        try:
            on_failure(db, settings, error)
        except Exception:
            logger.exception("on_failure a échoué")
    return ExportResult("failed", lines, sha, error, force_logged=forced is not None,
                        overwritten=0)


def reconcile(db: Session, settings: Settings, *, force: bool = False,
              actor: User | None = None,
              on_failure: Callable[[Session, Settings, str], None] | None = None,
              ) -> ExportResult:
    """Sérialisé dans le processus (verrou) et entre processus (flock hors du dossier pare-feu).

    Aucune transaction n'est tenue pendant les entrées/sorties fichier : courte lecture,
    fin de transaction, lecture/écriture du fichier, puis courte transaction d'état + audit."""
    if db.in_transaction():
        raise RuntimeError("reconcile() doit être appelé après commit")
    with _LOCK:
        try:
            settings.data_dir.mkdir(parents=True, exist_ok=True)
            lf = open(settings.data_dir / "export.lock", "a")
        except OSError as e:
            return _fail(db, settings, actor, on_failure,
                         f"verrou d'export inaccessible : {e.strerror or type(e).__name__}",
                         0, "")
        with lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                return _reconcile(db, settings, force=force, actor=actor, on_failure=on_failure)
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)


def _reconcile(db: Session, settings: Settings, *, force: bool = False,
              actor: User | None = None,
              on_failure: Callable[[Session, Settings, str], None] | None = None,
              ) -> ExportResult:
    try:
        active = active_values(db)
        last_hash = _get(db, "file.last_hash")
    finally:
        db.commit()  # lecture seule : on libère le verrou avant toute entrée/sortie fichier
    content = render_file(active, settings.wl_include_ipv6)
    data = content.encode("utf-8")
    sha = _sha(data)
    n_lines = len(content.splitlines())

    def fail(msg: str, forced: dict | None = None) -> ExportResult:
        return _fail(db, settings, actor, on_failure, msg, n_lines, sha, forced)

    path = settings.wl_output_dir / settings.wl_output_filename
    try:
        if path.is_symlink():  # on écrit à côté du vrai fichier, le lien est conservé
            try:
                path = path.resolve(strict=True)
            except FileNotFoundError:
                path = path.resolve()  # lien vers un fichier pas encore créé
    except (OSError, RuntimeError) as e:  # boucle de liens (RuntimeError avant 3.13)
        why = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
        return fail(f"lien symbolique invalide : {path} ({why})")

    if not path.parent.is_dir():
        return fail(f"dossier de sortie introuvable : {path.parent}")

    if path.is_dir():
        return fail(f"la cible est un dossier : {path}")

    current: bytes | None = None
    try:
        if path.exists():
            current = path.read_bytes()
    except OSError as e:
        return fail(f"lecture du fichier impossible : {e}")

    def clear_state():
        _set(db, "file.last_error", "")
        _set(db, "file.blocked", "false")
        _set(db, "file.blocked_extra", "[]")
        _set(db, "file.blocked_extra_count", "0")
        _set(db, "file.last_hash", sha)
        _set(db, "file.last_lines", str(n_lines))

    if current is not None and _sha(current) == sha:
        _commit_with_retry(db, clear_state)
        return ExportResult("unchanged", n_lines, sha)

    forced: dict | None = None
    if current is not None and current.strip() and _sha(current) != last_hash:
        known = set(active)
        text = current.decode("utf-8", errors="replace")
        extra = list(dict.fromkeys(
            ln for ln in (x.strip() for x in text.splitlines()) if ln and ln not in known))
        if extra:
            if not force:
                def block():
                    was_blocked = _get(db, "file.blocked") == "true"
                    _set(db, "file.blocked", "true")
                    _set(db, "file.blocked_extra", json.dumps(extra[:MAX_EXTRA]))
                    _set(db, "file.blocked_extra_count", str(len(extra)))
                    if not was_blocked:
                        log_event(db, actor=actor, action=Actions.FILE_BLOCKED,
                                  details={"extra": extra[:50], "count": len(extra)})
                _commit_with_retry(db, block)
                return ExportResult("blocked", n_lines, sha)
            forced = {"extra": extra[:50], "count": len(extra)}

    try:
        write_atomic(path, content)
    except OSError as e:
        # message stable (sans nom du fichier temporaire) pour ne pas inonder l'audit
        return fail(f"écriture impossible dans {path.parent} : {e.strerror or type(e).__name__}",
                    forced)

    def written():
        if forced is not None:
            log_event(db, actor=actor, action=Actions.FILE_FORCE_OVERWRITE,
                      details={**forced, "status": "written"})
        clear_state()
        _set(db, "file.last_written_at", utcnow().isoformat())
        log_event(db, actor=actor, action=Actions.FILE_WRITTEN,
                  details={"lines": n_lines, "sha256": sha})
    _commit_with_retry(db, written)
    return ExportResult("written", n_lines, sha, force_logged=forced is not None,
                        overwritten=forced["count"] if forced else 0)
