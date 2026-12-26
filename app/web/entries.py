"""Écrans des entrées : ajout (accueil), validation en direct, liste, détail, actions par ligne.

Règles de ce module :
- 403/404 uniquement via HTTPException ; une erreur de saisie est renvoyée en 200 (fragment ou page).
- Les services vérifient l'ABAC et commitent eux-mêmes ; les routes ne modifient jamais d'objet ORM.
- Verrou SQLite (BEGIN IMMEDIATE) : on lit, on construit des dicts simples, on `commit()` pour
  libérer le verrou, puis on rend le gabarit. Les gabarits n'ont aucun accès paresseux.
- Aucun audit ici : il est écrit par les services.
"""
import ipaddress
import json
import logging
from datetime import date, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import func, or_, select

from app import netutil, policy
from app.config import Settings, get_settings
from app.db import get_db
from app.models import AuditLog, Entry, Team, User
from app.services import entries as svc
from app.timeutil import to_local, utcnow
from app.web.deps import client_ip, current_user, is_htmx, render, require

router = APIRouter()
logger = logging.getLogger("app.web.entries")
SYSTEM_ERROR = "Erreur système : l'opération n'a pas pu aboutir. Consultez la page État."

PAGE_SIZE = 100
SOON_DAYS = 7
MAX_COVER_WARNINGS = 5
MAX_LINES_SHOWN = 200
BASE_TTL_CHOICES = (1, 7, 30, 90)

ACTION_LABELS = {
    "entry.added": "Ajoutée", "entry.duplicate": "Doublon refusé", "entry.denied": "Refus",
    "entry.extended": "Prolongée", "entry.reviewed": "Revue confirmée",
    "entry.removed": "Retirée", "entry.expired": "Expirée", "entry.review_due": "Revue due",
    "entry.escalated": "Escaladée", "entry.expiry_notice": "Avis d'expiration",
}


# ------------------------------------------------------------------ saisie

def parse_ttl(ttl: str, until: str) -> tuple[str, int | None, date | None]:
    """(kind, ttl_days, until) depuis les champs du formulaire ; ValueError (FR) sinon."""
    ttl = (ttl or "").strip()
    if ttl == "perm":
        return "perm", None, None
    if ttl == "custom":
        try:
            return "temp", None, date.fromisoformat((until or "").strip())
        except ValueError:
            raise ValueError("Choisissez une date d'expiration valide.") from None
    try:
        days = int(ttl)
    except ValueError:
        raise ValueError("Durée invalide.") from None
    if days < 1:
        raise ValueError("Durée invalide.")
    return "temp", days, None


def parse_team(team_id: str) -> int | None:
    team_id = (team_id or "").strip()
    if not team_id:
        return None
    try:
        return int(team_id)
    except ValueError:
        raise ValueError("Équipe invalide.") from None


def _cap_warnings(warnings) -> list[str]:
    """Messages d'avertissement ; COVERS/COVERED_BY limités aux 5 premiers, puis « et N autres »."""
    out, covers, hidden = [], 0, 0
    for w in warnings:
        if w.code in ("COVERS", "COVERED_BY"):
            covers += 1
            if covers > MAX_COVER_WARNINGS:
                hidden += 1
                continue
        out.append(w.message)
    if hidden:
        out.append(f"et {hidden} autres.")
    return out


_BADGES = {"ok": ("✅", "OK"), "warn": ("⚠️", "Avertissement"), "invalid": ("❌", "Invalide"),
           "dup": ("↺", "Déjà présent"), "denied": ("⛔", "Refusé")}


def lines_view(results, done: bool) -> tuple[list[dict], str]:
    """(lignes à afficher, résumé) à partir de LineResult."""
    lines, added = [], 0
    for r in results:
        warnings: list[str] = []
        if r.status == "added":
            added += 1
            kind = "warn" if r.warnings else "ok"
            warnings = _cap_warnings(r.warnings)
            text = "Ajoutée" if done else "Prête à être ajoutée"
        elif r.status == "duplicate":
            kind, text = "dup", r.message
        elif r.status == "invalid":
            kind, text = "invalid", r.message
        else:
            kind, text = "denied", r.message
        icon, label = _BADGES[kind]
        lines.append({"kind": kind, "icon": icon, "label": label, "value": r.value or r.raw,
                      "text": text, "warnings": warnings})
    total, ignored = len(results), len(results) - added
    if done:
        summary = (f"{added} ajoutée{'s' if added > 1 else ''}" if added
                   else "Aucune entrée ajoutée")
    elif added == 1:
        summary = "1 sera ajoutée"
    elif added:
        summary = f"{added} seront ajoutées"
    else:
        summary = "Aucune ne sera ajoutée"
    if ignored:
        summary += f" ({ignored} ignorée{'s' if ignored > 1 else ''})"
    hidden = max(0, total - MAX_LINES_SHOWN)
    if hidden:
        summary += f" - {hidden} lignes non affichées"
    return lines[:MAX_LINES_SHOWN], summary


def _ttl_chips(user: User, settings: Settings, selected: str) -> list[dict]:
    """Puces de durée ; celles au-delà du TTL max sont désactivées (infobulle)."""
    ttl_max = policy.effective_ttl_max(user)
    chips = []
    for days in sorted({*BASE_TTL_CHOICES, settings.default_ttl_days}):
        over = ttl_max is not None and days > ttl_max
        chips.append({"value": str(days), "label": f"{days} j", "disabled": over,
                      "title": f"Votre durée maximale est de {ttl_max} jours." if over else ""})
    if policy.can_add_permanent(user):
        chips.append({"value": "perm", "label": "Permanent", "disabled": False, "title": ""})
    chips.append({"value": "custom", "label": "Date…", "disabled": False,
                  "title": f"Jusqu'à {ttl_max} jours." if ttl_max is not None else ""})
    for c in chips:
        c["checked"] = c["value"] == selected and not c["disabled"]
    if not any(c["checked"] for c in chips):
        first = next((c for c in chips if not c["disabled"]), None)
        if first:
            first["checked"] = True
    return chips


def add_context(db, user: User, settings: Settings, form: dict | None = None,
                lines: list | None = None, summary: str = "", message: str = "",
                done: bool = False) -> dict:
    """Contexte du formulaire d'ajout (tout est précalculé : le gabarit ne charge rien)."""
    form = form or {}
    selected = form.get("ttl") or str(settings.default_ttl_days)
    chips = _ttl_chips(user, settings, selected)
    ttl_max = policy.effective_ttl_max(user)
    team_ids = policy.team_ids_of(user)
    teams = []
    if len(team_ids) > 1:
        teams = [{"id": t.id, "name": t.name}
                 for t in db.scalars(select(Team).where(Team.id.in_(team_ids)).order_by(Team.name))]
    today = to_local(utcnow()).date()
    return {
        "can_add": policy.has(user, "entry.add"),
        "chips": chips, "teams": teams,
        "form": {"values": form.get("values", ""), "until": form.get("until", ""),
                 "reason": form.get("reason", ""), "team_id": form.get("team_id", "")},
        "until_min": today.isoformat(),
        "until_max": (today + timedelta(days=ttl_max)).isoformat() if ttl_max is not None else "",
        "lines": lines or [], "summary": summary, "message": message, "done": done,
    }


def page_context(db, user: User, settings: Settings, count: int | None = None) -> dict:
    """Valeur du badge « À traiter » (une seule fois par page) ; `count` si déjà connu."""
    if count is None:
        count = svc.todo_for(db, user, settings)["count"]
    return {"todo_count": count}


# ------------------------------------------------------------------ lignes

def build_rows(db, user: User, entries: list[Entry], settings: Settings) -> list[dict]:
    """Dicts prêts pour _entry_row.html : auteur, équipe, dates locales et droits par ligne."""
    now = utcnow()
    rights = policy.rights_of(user)
    authors = {e.author_id for e in entries}
    teams = {e.team_id for e in entries if e.team_id is not None}
    emails = dict(db.execute(select(User.id, User.email).where(User.id.in_(authors))).all()) if authors else {}
    names = dict(db.execute(select(Team.id, Team.name).where(Team.id.in_(teams))).all()) if teams else {}
    rows = []
    for e in entries:
        active = e.status == "active"
        manage = active and policy.can_manage_entry(user, e, rights)
        temp, perm = e.kind == "temp", e.kind == "perm"
        review_due = active and perm and e.next_review_at is not None and e.next_review_at <= now
        days_left = None
        if active and temp and e.expires_at is not None:
            days_left = max(0, (e.expires_at - now).days)
        rows.append({
            "id": e.id, "value": e.value, "kind": e.kind, "status": e.status,
            "author": emails.get(e.author_id, "inconnu"), "team": names.get(e.team_id, ""),
            "reason": e.reason, "created_at": e.created_at, "expires_at": e.expires_at,
            "next_review_at": e.next_review_at, "ttl_days": e.ttl_days,
            "days_left": days_left,
            "soon": days_left is not None and (e.expires_at - now) < timedelta(days=SOON_DAYS),
            "review_due": review_due, "escalated": bool(e.escalated),
            "can_extend": manage and temp,
            "can_remove": manage,
            "can_review": review_due and policy.can_confirm_review(user, e, rights),
            "msg": "", "msg_kind": "",
        })
    return rows


def extend_options(user: User) -> list[dict]:
    ttl_max = policy.effective_ttl_max(user)
    return [{"value": str(d), "label": f"{d} j"} for d in BASE_TTL_CHOICES
            if ttl_max is None or d <= ttl_max]


# --------------------------------------------------------------------- accueil

@router.get("/")
def home(request: Request, user: User = Depends(current_user), db=Depends(get_db),
         settings: Settings = Depends(get_settings)):
    ctx = {**page_context(db, user, settings), **add_context(db, user, settings)}
    db.commit()
    return render(request, "add.html", ctx)


@router.post("/validate")
def validate(request: Request, values: str = Form(""), ttl: str = Form(""),
             until: str = Form(""), team_id: str = Form(""),
             user: User = Depends(require("entry.add")), db=Depends(get_db),
             settings: Settings = Depends(get_settings)):
    """Aperçu en direct (aucune écriture). Toujours 200 : les erreurs sont dans le fragment."""
    lines, summary, message = [], "", ""
    if values.strip():
        try:
            kind, days, until_d = parse_ttl(ttl or str(settings.default_ttl_days), until)
            results = svc.preview(db, user, values, kind=kind, ttl_days=days, until=until_d,
                                  team_id=parse_team(team_id), settings=settings)
            lines, summary = lines_view(results, done=False)
        except ValueError as exc:
            message = str(exc)
    db.commit()
    return render(request, "partials/_preview.html",
                  {"lines": lines, "summary": summary, "message": message, "done": False})


@router.post("/entries")
def add(request: Request, values: str = Form(""), ttl: str = Form(""), until: str = Form(""),
        reason: str = Form(""), team_id: str = Form(""),
        user: User = Depends(require("entry.add")), db=Depends(get_db),
        settings: Settings = Depends(get_settings)):
    """Ajout en un clic. Succès : formulaire vidé (durée et équipe conservées) + résultats."""
    form = {"values": values, "ttl": ttl, "until": until, "reason": reason, "team_id": team_id}
    lines, summary, message, done = [], "", "", False
    try:
        kind, days, until_d = parse_ttl(ttl or str(settings.default_ttl_days), until)
        results = svc.add_entries(db, user, values, kind=kind, ttl_days=days, until=until_d,
                                  team_id=parse_team(team_id), reason=reason,
                                  ip=client_ip(request, settings), settings=settings)
    except policy.AccessDenied as exc:
        db.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        message = str(exc)  # saisie conservée pour correction
    except OSError:
        logger.exception("ajout : erreur système")
        db.rollback()
        message = SYSTEM_ERROR
    else:
        lines, summary = lines_view(results, done=True)
        done = True
        # tout ce qui a été ajouté ou ignoré est dans le compte rendu : on vide le formulaire
        form = {"ttl": ttl, "team_id": team_id}
    ctx = add_context(db, user, settings, form, lines, summary, message, done)
    if is_htmx(request):
        db.commit()
        return render(request, "partials/_add_form.html", ctx)
    ctx.update(page_context(db, user, settings))
    db.commit()
    return render(request, "add.html", ctx)


# ----------------------------------------------------------------------- liste

def _search_clause(db, q: str):
    """Texte (valeur, auteur, justification) ; une IP ou un réseau saisi trouve aussi les CIDR
    actifs qui le contiennent. Le calcul d'inclusion se fait en Python (module ipaddress) sur
    les entrées actives de la même version : fiable pour IPv4 et IPv6, au plus un CIDR par
    longueur de préfixe peut contenir la saisie, donc la liste d'identifiants reste courte."""
    text = or_(Entry.value.icontains(q, autoescape=True),
               Entry.reason.icontains(q, autoescape=True),
               User.email.icontains(q, autoescape=True))
    try:
        _, net, _ = netutil.normalize(q)
    except ValueError:
        return text
    ids = []
    for eid, value in db.execute(select(Entry.id, Entry.value).where(
            Entry.status == "active", Entry.ip_version == net.version)):
        if net.subnet_of(ipaddress.ip_network(value, strict=False)):
            ids.append(eid)
    return or_(text, Entry.id.in_(ids)) if ids else text


@router.get("/entries")
def entries_list(request: Request, q: str = "", kind: str = "", mine: str = "", team: str = "",
                 soon: str = "", page: int = 1, user: User = Depends(require("entry.read")),
                 db=Depends(get_db), settings: Settings = Depends(get_settings)):
    q = q.strip()
    stmt = select(Entry).join(User, User.id == Entry.author_id).where(Entry.status == "active")
    if q:
        stmt = stmt.where(_search_clause(db, q))
    if kind in ("temp", "perm"):
        stmt = stmt.where(Entry.kind == kind)
    if mine:
        stmt = stmt.where(Entry.author_id == user.id)
    team_id = int(team) if team.strip().isdigit() else None
    if team_id is not None:
        stmt = stmt.where(Entry.team_id == team_id)
    if soon:
        stmt = stmt.where(Entry.kind == "temp",
                          Entry.expires_at < utcnow() + timedelta(days=SOON_DAYS))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(max(1, page), pages)
    found = list(db.scalars(stmt.order_by(Entry.created_at.desc(), Entry.id.desc())
                            .limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)))
    rows = build_rows(db, user, found, settings)
    all_teams = [{"id": i, "name": n} for i, n in db.execute(select(Team.id, Team.name).order_by(Team.name))]
    filters = {"q": q, "kind": kind if kind in ("temp", "perm") else "", "mine": "1" if mine else "",
               "team": str(team_id) if team_id is not None else "", "soon": "1" if soon else ""}
    qs = urlencode({k: v for k, v in filters.items() if v})
    ctx = {**page_context(db, user, settings), "rows": rows, "filters": filters,
           "teams": all_teams, "total": total, "page": page, "pages": pages, "qs": qs,
           "extend_options": extend_options(user), "page_size": PAGE_SIZE}
    db.commit()
    return render(request, "entries.html", ctx)


# ---------------------------------------------------------------------- détail

def _history(db, user: User, entry: Entry) -> list[dict]:
    """Historique d'audit de la valeur : événements `entry.*` dont `target` est la valeur de
    l'entrée (un périmètre de même valeur, `scope.*`, n'y figure pas).

    Tous les événements d'entrée (ajout, doublon, prolongation, revue, retrait, expiration,
    escalade) portent `target = value`. On ne cherche volontairement pas dans `details` : un
    `"id"` y désigne selon l'événement une entrée ou un utilisateur, d'où de fausses
    correspondances. Si la valeur a été ajoutée plusieurs fois (retirée puis rajoutée),
    l'historique de la valeur les regroupe. Chaque ligne passe par `policy.can_read_log` :
    l'historique n'est montré qu'à ceux qui ont le droit de lire ces journaux."""
    rows = db.scalars(select(AuditLog).where(AuditLog.target == entry.value,
                                             AuditLog.action.like("entry.%"))
                      .order_by(AuditLog.ts.desc(), AuditLog.id.desc()).limit(200)).all()
    rights = policy.rights_of(user)
    ids = policy.team_user_ids(user) if "log.read_team" in rights.perms else None
    out = []
    for r in rows:
        if not policy.can_read_log(user, r, ids, rights):
            continue
        try:
            details = json.loads(r.details) if r.details else {}
        except ValueError:
            details = {}
        shown = ", ".join(f"{k} : {v}" for k, v in details.items()
                          if k not in ("id", "value", "existing_id") and v not in (None, "", []))
        out.append({"ts": r.ts, "actor": r.actor_label,
                    "action": ACTION_LABELS.get(r.action, r.action), "details": shown})
    return out


def _detail_context(db, user: User, entry: Entry, settings: Settings, row: dict | None = None) -> dict:
    row = row or build_rows(db, user, [entry], settings)[0]
    names = dict(db.execute(select(User.id, User.email).where(
        User.id.in_([i for i in (entry.last_reviewed_by_id, entry.removed_by_id) if i]))).all())
    return {**page_context(db, user, settings), "r": row, "rows": [row], "entry": entry,
            "reviewed_by": names.get(entry.last_reviewed_by_id, ""),
            "removed_by": names.get(entry.removed_by_id, ""),
            "history": _history(db, user, entry), "extend_options": extend_options(user)}


def _get_entry(db, entry_id: int) -> Entry:
    entry = db.get(Entry, entry_id)
    if entry is None:
        db.commit()  # fin de transaction sans expirer `user` (le gabarit d'erreur le relit)
        raise HTTPException(status_code=404)
    return entry


@router.get("/entries/{entry_id}")
def entry_detail(request: Request, entry_id: int, user: User = Depends(require("entry.read")),
                 db=Depends(get_db), settings: Settings = Depends(get_settings)):
    entry = _get_entry(db, entry_id)
    ctx = _detail_context(db, user, entry, settings)
    db.commit()
    return render(request, "entry.html", ctx)


# --------------------------------------------------------------- actions par ligne

def _row_response(request: Request, db, user: User, entry: Entry, settings: Settings,
                  msg: str, kind: str):
    """Fragment de ligne mis à jour (HTMX) ; sans JavaScript, la page de détail."""
    row = build_rows(db, user, [entry], settings)[0]
    row["msg"], row["msg_kind"] = msg, kind
    if is_htmx(request):
        ctx = {"r": row, "extend_options": extend_options(user)}
        db.commit()
        return render(request, "partials/_entry_row.html", ctx)
    ctx = _detail_context(db, user, entry, settings, row)
    db.commit()
    return render(request, "entry.html", ctx)


def _run(request, entry_id, user, db, settings, action, ok_message):
    entry = _get_entry(db, entry_id)
    try:
        action(entry)
    except policy.AccessDenied as exc:
        db.commit()  # idem : `user` reste lisible par la page d'erreur
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except ValueError as exc:
        return _row_response(request, db, user, entry, settings, str(exc), "error")
    except OSError:
        logger.exception("action sur l'entrée %s : erreur système", entry_id)
        db.rollback()
        return _row_response(request, db, user, entry, settings, SYSTEM_ERROR, "error")
    return _row_response(request, db, user, entry, settings, ok_message(entry), "ok")


@router.post("/entries/{entry_id}/extend")
def extend(request: Request, entry_id: int, ttl: str = Form(""),
           user: User = Depends(require("entry.read")), db=Depends(get_db),
           settings: Settings = Depends(get_settings)):
    try:
        days = int(ttl) if ttl.strip() else None
    except ValueError:
        days = -1  # refusé par le service (« Durée invalide »)
    ip = client_ip(request, settings)
    return _run(request, entry_id, user, db, settings,
                lambda e: svc.extend(db, user, e, ttl_days=days, ip=ip, settings=settings),
                lambda e: f"Prolongée jusqu'au {to_local(e.expires_at):%d/%m/%Y %H:%M}.")


@router.post("/entries/{entry_id}/review")
def review(request: Request, entry_id: int, user: User = Depends(require("entry.read")),
           db=Depends(get_db), settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _run(request, entry_id, user, db, settings,
                lambda e: svc.confirm_review(db, user, e, ip=ip, settings=settings),
                lambda e: f"Revue confirmée, prochaine le {to_local(e.next_review_at):%d/%m/%Y}.")


@router.post("/entries/{entry_id}/remove")
def remove(request: Request, entry_id: int, reason: str = Form(""),
           user: User = Depends(require("entry.read")), db=Depends(get_db),
           settings: Settings = Depends(get_settings)):
    ip = client_ip(request, settings)
    return _run(request, entry_id, user, db, settings,
                lambda e: svc.remove(db, user, e, reason, ip=ip, settings=settings),
                lambda e: "Entrée retirée.")
