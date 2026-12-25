"""Journal d'audit : liste filtrable (pagination à 100) et export CSV.

Visibilité : appliquée en SQL par `policy.log_visibility` (même sémantique que `can_read_log`).
Les dates `from` / `to` sont des jours dans le fuseau de l'application (TZ). Les paramètres sont
lus comme des chaînes : une saisie invalide donne un message, jamais un 422.
Export : au plus CSV_MAX_ROWS lignes (les plus récentes), construit en mémoire ; la transaction
est terminée avant de répondre. L'export n'est pas journalisé."""
import csv
import io
from datetime import date, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select

from app import policy
from app.config import Settings, get_settings
from app.db import get_db
from app.models import AuditLog, User
from app.timeutil import start_of_day_local, to_local, utcnow
from app.web.deps import current_user, render, require
from app.web.entries import page_context

router = APIRouter()

PAGE_SIZE = 100
CSV_MAX_ROWS = 50_000
CSV_COLUMNS = ("ts_local", "actor", "action", "target", "details", "source_ip")
READ_PERMS = ("log.read_own", "log.read_team", "log.read_all")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _parse_day(raw: str, label: str) -> date | None:
    raw = raw.strip()
    if not raw:
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        raise ValueError(f"Date « {label} » invalide : utilisez le format AAAA-MM-JJ.") from None


def _filters(params) -> dict:
    return {k: (params.get(k) or "").strip() for k in ("from", "to", "actor", "action", "q")}


def _where(stmt, filters: dict):
    """Applique les filtres ; ValueError (FR) si une date est invalide."""
    d_from, d_to = _parse_day(filters["from"], "du"), _parse_day(filters["to"], "au")
    if d_from and d_to and d_from > d_to:
        raise ValueError("La date de début est postérieure à la date de fin.")
    if d_from:
        stmt = stmt.where(AuditLog.ts >= start_of_day_local(d_from))
    if d_to:
        stmt = stmt.where(AuditLog.ts < start_of_day_local(d_to + timedelta(days=1)))
    if filters["actor"]:
        stmt = stmt.where(AuditLog.actor_label.icontains(filters["actor"], autoescape=True))
    if filters["action"]:
        stmt = stmt.where(AuditLog.action.icontains(filters["action"], autoescape=True))
    if filters["q"]:
        q = filters["q"]
        stmt = stmt.where(AuditLog.target.icontains(q, autoescape=True)
                          | AuditLog.details.icontains(q, autoescape=True))
    return stmt


def _visible(db, user: User):
    """(rights, requête de base) ; 403 si aucun droit de lecture des journaux."""
    rights = policy.rights_of(user)
    if not any(p in rights.perms for p in READ_PERMS):
        db.commit()  # fin de transaction : le gabarit d'erreur relit `user`
        raise HTTPException(status_code=403,
                            detail="Vous n'avez pas le droit d'accéder à cette page.")
    return select(AuditLog).where(policy.log_visibility(user, rights)), rights


def _qs(filters: dict) -> str:
    return urlencode({k: v for k, v in filters.items() if v})


def _int(raw: str) -> int:
    try:
        return int(raw)
    except ValueError:
        return 1


@router.get("/logs")
def logs_list(request: Request, user: User = Depends(current_user), db=Depends(get_db),
              settings: Settings = Depends(get_settings)):
    params = request.query_params
    filters = _filters(params)
    base, rights = _visible(db, user)
    error, rows, total, page, pages = "", [], 0, 1, 1
    try:
        stmt = _where(base, filters)
    except ValueError as exc:
        error = str(exc)
    else:
        total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        pages = max(1, -(-total // PAGE_SIZE))
        page = min(max(1, _int(params.get("page", "1"))), pages)
        found = db.scalars(stmt.order_by(AuditLog.ts.desc(), AuditLog.id.desc())
                           .limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)).all()
        rows = [{"ts": r.ts, "actor": r.actor_label, "action": r.action,
                 "target": r.target or "", "details": r.details or "",
                 "ip": r.source_ip or ""} for r in found]
    qs = _qs(filters)
    ctx = {**page_context(db, user, settings), "rows": rows, "filters": filters, "error": error,
           "total": total, "page": page, "pages": pages, "qs": qs,
           "can_export": "log.export" in rights.perms, "csv_max": CSV_MAX_ROWS,
           "page_size": PAGE_SIZE}
    db.commit()
    return render(request, "logs.html", ctx)


def csv_cell(value) -> str:
    """Neutralise l'injection de formule (tableur) : apostrophe devant =, +, -, @, tab, CR."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


@router.get("/logs.csv")
def logs_csv(request: Request, user: User = Depends(require("log.export")), db=Depends(get_db)):
    filters = _filters(request.query_params)
    base, _ = _visible(db, user)
    try:
        stmt = _where(base, filters)
    except ValueError:
        db.commit()
        return RedirectResponse("/logs?" + _qs(filters), status_code=303)
    cols = stmt.with_only_columns(AuditLog.ts, AuditLog.actor_label, AuditLog.action,
                                  AuditLog.target, AuditLog.details, AuditLog.source_ip)
    found = db.execute(cols.order_by(AuditLog.ts.desc(), AuditLog.id.desc())
                       .limit(CSV_MAX_ROWS)).all()
    db.commit()  # libère le verrou avant de construire le CSV (colonnes seules, pas d'ORM)
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";", lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for ts, actor, action, target, details, ip in found:
        writer.writerow([csv_cell(c) for c in (
            to_local(ts).strftime("%Y-%m-%d %H:%M:%S"), actor, action, target, details, ip)])
    name = f"journal-{to_local(utcnow()).strftime('%Y%m%d-%H%M%S')}.csv"
    return Response("\ufeff" + out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
