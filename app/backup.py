"""Sauvegarde quotidienne de la base SQLite (API de sauvegarde en ligne, cohérente sous WAL)."""
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

from app import db as dbmod
from app.audit import Actions, log_event
from app.config import Settings
from app.timeutil import to_local, utcnow

logger = logging.getLogger("app.backup")

KEEP = 30


def _prune(directory: Path) -> None:
    files = sorted(directory.glob("wl-????????.db"))
    for old in files[:-KEEP]:
        try:
            old.unlink()
        except OSError:
            logger.exception("suppression de l'ancienne sauvegarde %s impossible", old)


def run(settings: Settings) -> Path | None:
    """Copie la base vers DATA_DIR/backups/wl-YYYYMMDD.db, garde les 30 plus récentes, audite.

    Sans fichier de base (mémoire, absent) : journalise et ne fait rien."""
    source = dbmod.engine.url.database
    if not source or source == ":memory:" or not Path(source).is_file():
        logger.error("sauvegarde impossible : fichier de base introuvable (%r)", source)
        return None
    directory = settings.data_dir / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"wl-{to_local(utcnow()):%Y%m%d}.db"
    tmp = directory / f".{target.name}.tmp"
    tmp.unlink(missing_ok=True)
    try:
        src = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
        try:
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)
    _prune(directory)
    with dbmod.session_scope() as db:
        log_event(db, actor=None, action=Actions.SYSTEM_BACKUP, target=target.name,
                  details={"file": target.name, "size": target.stat().st_size})
    return target
