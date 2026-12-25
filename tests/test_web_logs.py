import csv
import io
from datetime import datetime

from sqlalchemy import select

from app import policy
from app.audit import Actions, log_event
from app.models import AuditLog, Session
from app.security import session_handle
from app.timeutil import utcnow
from app.web.logs import csv_cell
from tests.test_web_entries import fresh, login, mk


def add_log(db, actor=None, action="entry.added", target="10.0.0.1", ts=None, details=None,
            ip="1.2.3.4"):
    row = log_event(db, actor=actor, action=action, target=target, details=details, ip=ip)
    if ts is not None:
        row.ts = ts
    db.commit()
    return row


def rows_of(html):
    return html.count("<tr><td>")


def test_contributor_sees_only_own_logs(client, db, make_user):
    me, other = mk(make_user), mk(make_user)
    add_log(db, me, target="10.0.0.1")
    add_log(db, other, target="10.0.0.2")
    add_log(db, None, action="system.started", target="")
    login(client, me)
    html = client.get("/logs").text
    assert "10.0.0.1" in html and "10.0.0.2" not in html and "system.started" not in html
    assert 'href="/logs"' in html and 'href="/account"' in html
    assert "logs.csv" not in html  # pas de droit d'export


def test_responsable_sees_team_logs(client, db, make_user, make_team):
    team = make_team()
    boss = mk(make_user, role="Responsable", teams=[team])
    mate = mk(make_user, teams=[team])
    stranger = mk(make_user)
    add_log(db, boss, target="10.0.0.1")
    add_log(db, mate, target="10.0.0.2")
    add_log(db, stranger, target="10.0.0.3")
    add_log(db, None, action="system.started", target="")
    login(client, boss)
    html = client.get("/logs").text
    assert "10.0.0.1" in html and "10.0.0.2" in html
    assert "10.0.0.3" not in html and "system.started" not in html


def test_reader_without_log_permission_gets_403(client, make_user):
    login(client, mk(make_user, role="Lecteur"))
    assert client.get("/logs").status_code == 403
    assert 'href="/logs"' not in client.get("/").text


def test_sql_filter_agrees_with_can_read_log(db, make_user, make_team):
    team = make_team()
    users = [mk(make_user, role="Responsable", teams=[team]), mk(make_user, teams=[team]),
             mk(make_user), mk(make_user, role="Auditeur"), mk(make_user, role="Lecteur"),
             mk(make_user, role="Admin")]
    for actor in (*users, None):
        add_log(db, actor, target=f"t{actor.id if actor else 0}")
    logs = db.scalars(select(AuditLog)).all()
    for viewer in users:
        expected = {r.id for r in logs if policy.can_read_log(viewer, r)}
        got = set(db.scalars(select(AuditLog.id).where(policy.log_visibility(viewer))))
        assert got == expected, viewer.email


def test_filters_dates_in_app_tz_and_text(client, db, make_user):
    aud = mk(make_user, role="Auditeur")
    # 23:30 UTC le 14/06 = 01:30 le 15/06 à Paris (UTC+2)
    add_log(db, None, target="late-utc", ts=datetime(2026, 6, 14, 23, 30))
    add_log(db, None, target="noon", ts=datetime(2026, 6, 15, 10, 0))
    add_log(db, None, action="entry.removed", target="gone", ts=datetime(2026, 6, 16, 10, 0),
            details={"why": "oups"})
    login(client, aud)
    html = client.get("/logs", params={"from": "2026-06-15", "to": "2026-06-15"}).text
    assert "late-utc" in html and "noon" in html and "gone" not in html
    assert "gone" in client.get("/logs", params={"action": "removed"}).text
    assert "noon" not in client.get("/logs", params={"action": "removed"}).text
    assert "gone" in client.get("/logs", params={"q": "oups"}).text
    assert "noon" not in client.get("/logs", params={"q": "oups"}).text


def test_invalid_filters_are_friendly(client, make_user):
    login(client, mk(make_user, role="Auditeur"))
    r = client.get("/logs", params={"from": "pas-une-date", "page": "abc"})
    assert r.status_code == 200 and "invalide" in r.text
    r = client.get("/logs", params={"from": "2026-06-16", "to": "2026-06-15"})
    assert r.status_code == 200 and "postérieure" in r.text
    r = client.get("/logs.csv", params={"to": "x"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/logs?")


def test_pagination_100(client, db, make_user):
    aud = mk(make_user, role="Auditeur")
    for i in range(120):
        db.add(AuditLog(ts=utcnow(), actor_label="x", action="entry.added", target=f"n{i}"))
    db.commit()
    login(client, aud)
    p1, p2 = client.get("/logs").text, client.get("/logs?page=2").text
    assert rows_of(p1) == 100 and "Page 1 sur" in p1
    assert 0 < rows_of(p2) < 100 and "Précédente" in p2 and "Page 2 sur 2" in p2


def test_csv_requires_export_permission(client, make_user):
    login(client, mk(make_user, role="Responsable"))
    assert client.get("/logs.csv").status_code == 403


def test_csv_filtered_and_bom(client, db, make_user):
    aud = mk(make_user, role="Auditeur")
    add_log(db, None, target="keep", ts=datetime(2026, 6, 15, 10, 0), details={"a": "é;b"})
    add_log(db, None, target="drop", ts=datetime(2026, 6, 20, 10, 0))
    login(client, aud)
    before = len(fresh(db, AuditLog))
    r = client.get("/logs.csv", params={"to": "2026-06-16"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith("attachment;")
    assert r.content.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig")), delimiter=";"))
    assert rows[0] == ["ts_local", "actor", "action", "target", "details", "source_ip"]
    body = rows[1:]
    assert "keep" in [x[3] for x in body] and "drop" not in [x[3] for x in body]
    keep = next(x for x in body if x[3] == "keep")
    assert keep[0] == "2026-06-15 12:00:00" and keep[1] == "système"
    assert "é;b" in keep[4] and keep[5] == "1.2.3.4"
    assert len(fresh(db, AuditLog)) == before  # l'export n'est pas journalisé


def test_csv_neutralizes_formula_injection(client, db, make_user):
    aud = mk(make_user, role="Auditeur")
    add_log(db, None, target="=cmd()", details={"x": 1})
    add_log(db, None, target="@SUM(A1)", action="+1")
    add_log(db, None, target="-2", action="\tx")
    login(client, aud)
    text = client.get("/logs.csv").content.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text), delimiter=";"))
    targets = {r[3] for r in rows[1:]}
    assert {"'=cmd()", "'@SUM(A1)", "'-2"} <= targets
    assert "=cmd()" not in targets
    assert {r[2] for r in rows[1:]} >= {"'+1", "'\tx"}
    for r in rows[1:]:
        for cell in r:
            assert not cell.startswith(("=", "+", "-", "@", "\t", "\r"))
    assert csv_cell("\rx") == "'\rx" and csv_cell("ok") == "ok" and csv_cell(None) == ""


def test_account_shows_effective_scopes(client, db, make_user, make_team):
    team = make_team(name="Réseau", scopes=["10.10.0.0/16"], ttl_max_days=30, can_permanent=False)
    u = mk(make_user, teams=[team], ttl_max_days=60)
    login(client, u)
    html = client.get("/account").text
    assert "Contributeur" in html and "Réseau" in html and "10.10.0.0/16" in html
    assert "60 jours" in html and "non autorisées" in html
    assert "Session actuelle" in html and u.email in html
    assert html.count("<tr><td>") >= 2  # une connexion, une session
    assert "À traiter" in html and 'href="/account/password"' in html


def test_account_revoke_other_session_and_current(client, db, make_user):
    u, other = mk(make_user), mk(make_user)
    tok = login(client, u)
    mine = Session(id="b" * 64, user_id=u.id, csrf_token="x", ip="9.9.9.9")
    theirs = Session(id="c" * 64, user_id=other.id, csrf_token="y")
    db.add_all([mine, theirs])
    db.commit()
    h = {"X-CSRF-Token": tok}
    # session d'un autre : 404 et rien de révoqué
    assert client.post("/account/sessions/revoke", data={"handle": session_handle(theirs.id)},
                       headers=h).status_code == 404
    assert client.post("/account/sessions/revoke", data={"handle": "zz"},
                       headers=h).status_code == 404
    assert fresh(db, Session, id=theirs.id)[0].revoked is False
    # une autre session de soi
    r = client.post("/account/sessions/revoke", data={"handle": session_handle(mine.id)}, headers=h,
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/account"
    assert fresh(db, Session, id=mine.id)[0].revoked is True
    audit = fresh(db, AuditLog, action=Actions.USER_SESSION_REVOKED)
    assert len(audit) == 1 and audit[0].actor_id == u.id
    assert "9.9.9.9" in audit[0].details and "session_created_at" in audit[0].details
    assert session_handle(mine.id) not in audit[0].details
    assert fresh(db, Session, id=mine.id)[0].revoked  # déjà révoquée : 404
    assert client.post("/account/sessions/revoke", data={"handle": session_handle(mine.id)},
                       headers=h).status_code == 404
    # la session courante : déconnexion
    cur = next(s for s in fresh(db, Session, user_id=u.id) if not s.revoked)
    r = client.post("/account/sessions/revoke", data={"handle": session_handle(cur.id)}, headers=h,
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_revoke_requires_csrf(client, db, make_user):
    u = mk(make_user)
    login(client, u)
    s = Session(id="d" * 64, user_id=u.id, csrf_token="x")
    db.add(s)
    db.commit()
    assert client.post("/account/sessions/revoke", data={"handle": session_handle(s.id)}).status_code == 403


def test_account_html_never_exposes_session_hash_or_token(client, db, make_user):
    u = mk(make_user)
    login(client, u)
    raw = client.cookies.get("wl_session")
    cur = fresh(db, Session, user_id=u.id)[0]
    html = client.get("/account").text
    assert cur.id not in html and raw not in html
    assert session_handle(cur.id) in html


def test_csv_built_after_lock_released(client, db, make_user, settings, monkeypatch):
    import app.web.logs as web_logs
    from tests.test_web_auth import _probe
    aud = mk(make_user, role="Auditeur")
    add_log(db, None, target="keep")
    login(client, aud)
    res = _probe(monkeypatch, settings, [(web_logs, "csv_cell")])
    r = client.get("/logs.csv")
    assert r.status_code == 200 and res and all(res)
