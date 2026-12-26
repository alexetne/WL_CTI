"""Page État, écrasement forcé du fichier pare-feu et flux HTTP du fichier (`/feed/...`).

Verrou SQLite (BEGIN IMMEDIATE) : on lit l'état, on commite, puis on rend. `reconcile` exige
une session sans transaction et la lecture du fichier du flux se fait avant la courte
transaction qui note le dernier accès."""
import hmac
import ipaddress
import logging

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.exc import SQLAlchemyError

from app import exporter, jobs, mailer
from app.audit import Actions, log_event
from app.config import Settings, get_settings
from app.db import get_db
from app.models import AppState, User
from app.netutil import unmap_address, unmap_network
from app.timeutil import utcnow
from app.web.deps import banner_state, client_ip, render, require
from app.web.entries import page_context

logger = logging.getLogger("app.web.status")
router = APIRouter()

JOB_LABELS = {
    "every_5min": "Expirations et réconciliation du fichier",
    "hourly": "Avis d'expiration, revues et escalades",
    "mail": "Envoi des mails",
    "backup": "Sauvegarde de la base",
    "digest": "Digest quotidien des admins",
}
EXTRA_SHOWN = 100


# ------------------------------------------------------------------- page État

def _status_context(request: Request, db, user: User, settings: Settings, message: str = "",
                    ok: str = "") -> dict:
    state = exporter.get_state(db)
    extra = state["file.blocked_extra"] or []
    runs = jobs.next_runs(getattr(request.app.state, "scheduler", None))
    return {
        **page_context(db, user, settings),
        "file": {
            "path": str(settings.wl_output_dir / settings.wl_output_filename),
            "written_at": state["file.last_written_at"],
            "lines": state["file.last_lines"],
            "hash": (state["file.last_hash"] or "")[:12],
            "error": state["file.last_error"] or "",
            "blocked": bool(state["file.blocked"]),
            "extra": extra[:EXTRA_SHOWN],
            "extra_count": state["file.blocked_extra_count"] or len(extra),
            "empty": (state["file.last_hash"] is not None and state["file.last_lines"] == 0
                      and not state["file.blocked"]),
        },
        "mail": {"ok_at": state["mail.last_ok_at"], "error": state["mail.last_error"] or ""},
        "feed": {"enabled": settings.feed_enabled, "last_access_at": state["feed.last_access_at"],
                 "url": f"/feed/{settings.wl_output_filename}"},
        "jobs": [{"label": JOB_LABELS.get(job_id, job_id), "next": nxt}
                 for job_id, nxt in sorted(runs.items())],
        "scheduler": bool(runs),
        "can_force": request.state.nav.get("system.force_overwrite", False),
        "message": message, "ok": ok,
    }


def _status_page(request, db, user, settings, message="", ok=""):
    ctx = _status_context(request, db, user, settings, message, ok)
    db.commit()
    return render(request, "status.html", ctx)


@router.get("/status")
def status(request: Request, user: User = Depends(require("system.status")), db=Depends(get_db),
           settings: Settings = Depends(get_settings)):
    return _status_page(request, db, user, settings)


@router.post("/status/force-overwrite")
def force_overwrite(request: Request, confirm: str = Form(""),
                    user: User = Depends(require("system.force_overwrite")),
                    db=Depends(get_db), settings: Settings = Depends(get_settings)):
    """Écrase le fichier cible malgré des lignes inconnues de la base. La confirmation est
    toujours journalisée (file.force_overwrite, avec l'acteur et le résultat) : par `reconcile`
    quand il a écrasé des lignes inconnues, sinon ici."""
    if confirm != "1":
        return _status_page(request, db, user, settings,
                            "Cochez « je confirme » pour écraser le fichier.")
    db.commit()  # reconcile() exige une session sans transaction
    result = exporter.reconcile(db, settings, force=True, actor=user,
                                on_failure=mailer.alert_file_failure)
    if not result.force_logged:
        log_event(db, actor=user, action=Actions.FILE_FORCE_OVERWRITE,
                  ip=client_ip(request, settings),
                  details={"status": result.status, "overwritten": result.overwritten,
                           "lines": result.lines, "error": result.error or None})
        db.commit()
    request.state.banner = banner_state(db)  # le bandeau reflète le nouvel état du fichier
    if result.status == "written":
        return _status_page(request, db, user, settings,
                            ok=f"Fichier réécrit ({result.lines} ligne(s)).")
    if result.status == "unchanged":
        return _status_page(request, db, user, settings, ok="Le fichier était déjà à jour.")
    return _status_page(request, db, user, settings,
                        f"Écriture impossible : {result.error or result.status}.")


# ------------------------------------------------------------------------ flux

def _ip_allowed(ip: str, allowed: list[str]) -> bool:
    """IP dans FEED_ALLOWED_IPS (IP ou CIDR) ? Liste vide : tout est refusé (§5.4 : l'accès
    est limité par cette liste)."""
    try:
        addr = unmap_address(ipaddress.ip_address(ip))
    except ValueError:
        return False
    for raw in allowed:
        try:
            net = unmap_network(ipaddress.ip_network(raw.strip(), strict=False))
        except ValueError:
            logger.warning("FEED_ALLOWED_IPS : valeur ignorée %r", raw)
            continue
        if addr.version == net.version and addr in net:
            return True
    return False


def _token_ok(request: Request, expected: str, query_token: str) -> bool:
    supplied = query_token
    if not supplied:
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer":
            supplied = value.strip()
    return hmac.compare_digest(supplied.encode(), expected.encode())


@router.get("/feed/{name}")
def feed(request: Request, name: str, token: str = "", db=Depends(get_db),
         settings: Settings = Depends(get_settings)):
    """Fichier sur disque, tel que lu par le pare-feu. Pas d'audit, pas de session."""
    if not settings.feed_enabled or name != settings.wl_output_filename:
        raise HTTPException(status_code=404)
    if not _ip_allowed(client_ip(request, settings), settings.feed_allowed_ips):
        raise HTTPException(status_code=403, detail="Accès au flux refusé.")
    if settings.feed_token and not _token_ok(request, settings.feed_token, token):
        raise HTTPException(status_code=403, detail="Accès au flux refusé.")
    try:
        data = (settings.wl_output_dir / settings.wl_output_filename).read_bytes()
    except OSError:
        raise HTTPException(status_code=503) from None
    try:
        row = db.get(AppState, "feed.last_access_at")
        if row is None:
            db.add(AppState(key="feed.last_access_at", value=utcnow().isoformat()))
        else:
            row.value = utcnow().isoformat()
        db.commit()
    except SQLAlchemyError:
        db.rollback()  # le fichier est servi même si l'horodatage n'a pas pu être noté
        logger.warning("dernier accès au flux non enregistré", exc_info=True)
    return Response(content=data, media_type="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-store"})
