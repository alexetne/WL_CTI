import re
from datetime import timedelta
from types import SimpleNamespace

from app.models import AuditLog, MailOutbox, ResetToken, Session, User
from app.security import hash_password
from app.services import users as users_svc
from app.timeutil import utcnow
from app.web.deps import GENERIC_LOGIN_ERROR, client_ip

PW = "Correct-Horse-42"


def mk(make_user, **kw):
    kw.setdefault("password_hash", hash_password(PW))
    kw.setdefault("password_changed_at", utcnow())
    return make_user(**kw)


def login(client, email, pw=PW):
    return client.post("/login", data={"email": email, "password": pw}, follow_redirects=False)


def fresh(db, model, **flt):
    db.commit()
    try:
        return db.query(model).populate_existing().filter_by(**flt).all()
    finally:
        db.commit()  # libère le verrou (BEGIN IMMEDIATE) sans expirer les objets


def session_row(db):
    rows = fresh(db, Session)
    return rows[-1]


def actions(db):
    return [a.action for a in fresh(db, AuditLog)]


def test_login_success_sets_cookie_and_audits(client, db, make_user):
    u = mk(make_user)
    r = login(client, u.email)
    assert r.status_code == 303 and r.headers["location"] == "/"
    sc = r.headers["set-cookie"]
    assert "wl_session=" in sc and "HttpOnly" in sc and "SameSite=lax" in sc
    token = client.cookies["wl_session"]
    s = session_row(db)
    assert s.id != token and len(s.id) == 64 and s.user_id == u.id and s.csrf_token
    assert "auth.login" in actions(db)
    assert "Accueil" in client.get("/").text


def test_login_rotates_session_and_logout(client, db, make_user):
    u = mk(make_user)
    login(client, u.email)
    first = client.cookies["wl_session"]
    login(client, u.email)
    assert client.cookies["wl_session"] != first
    rows = fresh(db, Session)
    assert [s.revoked for s in rows] == [True, False]
    csrf = rows[-1].csrf_token
    assert client.post("/logout", follow_redirects=False).status_code == 403
    r = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert "auth.logout" in actions(db)
    assert client.get("/", follow_redirects=False).status_code == 303


def test_lockout_after_5_failures(client, db, make_user, settings):
    u = mk(make_user)
    for _ in range(settings.login_max_failures):
        assert login(client, u.email, "mauvais").status_code == 401
    row = fresh(db, User, id=u.id)[0]
    assert row.locked_until is not None and row.failed_logins == 0
    assert "auth.locked" in actions(db)
    r = login(client, u.email, PW)
    assert r.status_code == 401 and GENERIC_LOGIN_ERROR in r.text
    assert "wl_session" not in client.cookies


def test_failures_reset_on_success(client, db, make_user):
    u = mk(make_user)
    login(client, u.email, "x")
    assert fresh(db, User, id=u.id)[0].failed_logins == 1
    assert login(client, u.email).status_code == 303
    assert fresh(db, User, id=u.id)[0].failed_logins == 0


def test_same_error_for_unknown_email(client, make_user):
    u = mk(make_user)
    s = mk(make_user, state="suspended")
    bodies = {re.sub(r'value="[^"]*"', "", login(client, e, p).text) for e, p in [
        ("nobody@example.com", PW), (u.email, "mauvais"), (s.email, PW)]}
    assert len(bodies) == 1 and GENERIC_LOGIN_ERROR in bodies.pop()


def test_inactive_user_cannot_login_and_reason_audited(client, db, make_user):
    s = mk(make_user, state="suspended")
    assert login(client, s.email).status_code == 401
    d = [a.details for a in fresh(db, AuditLog) if a.action == "auth.login_failed"]
    assert "inactive:suspended" in d[-1]


def test_ip_rate_limit(client, make_user):
    for _ in range(20):
        assert login(client, "x@example.com", "x").status_code == 401
    r = login(client, "x@example.com", "x")
    assert r.status_code == 429 and "Trop de tentatives" in r.text


def test_forced_password_change_redirect(client, make_user):
    u = mk(make_user, must_change_password=True)
    login(client, u.email)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/account/password"
    assert client.get("/account/password").status_code == 200


def test_expired_password_forces_change(client, make_user, settings):
    settings.password_max_age_days = 30
    u = mk(make_user, password_changed_at=utcnow() - timedelta(days=60))
    login(client, u.email)
    assert client.get("/", follow_redirects=False).headers["location"] == "/account/password"


def test_csrf_required_on_post(client, db, make_user):
    u = mk(make_user, must_change_password=True)
    login(client, u.email)
    csrf = session_row(db).csrf_token
    data = {"current_password": PW, "new_password": "Another-Pass-77",
            "confirm_password": "Another-Pass-77"}
    assert client.post("/account/password", data=data).status_code == 403
    assert client.post("/account/password", data={**data, "csrf_token": "bad"}).status_code == 403
    r = client.post("/account/password", data=data, headers={"X-CSRF-Token": csrf},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert "auth.password_changed" in actions(db)
    assert client.get("/", follow_redirects=False).status_code == 200


def test_csrf_in_base_template(client, db, make_user):
    u = mk(make_user)
    login(client, u.email)
    assert session_row(db).csrf_token in client.get("/").text


def test_password_change_validation(client, db, make_user):
    u = mk(make_user)
    login(client, u.email)
    csrf = session_row(db).csrf_token
    for data in ({"current_password": "faux", "new_password": "Another-Pass-77",
                  "confirm_password": "Another-Pass-77"},
                 {"current_password": PW, "new_password": "court", "confirm_password": "court"},
                 {"current_password": PW, "new_password": PW, "confirm_password": PW}):
        r = client.post("/account/password", data={**data, "csrf_token": csrf})
        assert r.status_code == 400 and 'role="alert"' in r.text


def test_password_change_revokes_other_sessions(client, db, make_user):
    from fastapi.testclient import TestClient
    u = mk(make_user)
    login(client, u.email)
    other = TestClient(client.app)
    login(other, u.email)
    csrf = session_row(db).csrf_token  # dernière session = celle de `other`
    mine = [s for s in fresh(db, Session) if s.id != session_row(db).id][0]
    r = client.post("/account/password", data={
        "csrf_token": mine.csrf_token, "current_password": PW,
        "new_password": "Another-Pass-77", "confirm_password": "Another-Pass-77"},
        follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/", follow_redirects=False).status_code == 200
    assert other.get("/", follow_redirects=False).status_code == 303
    assert csrf != mine.csrf_token


def test_forgot_same_response_and_reset_flow(client, db, make_user, settings):
    u = mk(make_user)
    s = mk(make_user, state="suspended")
    r1 = client.post("/forgot", data={"email": u.email})
    r2 = client.post("/forgot", data={"email": "nobody@example.com"})
    r3 = client.post("/forgot", data={"email": s.email})
    assert r1.status_code == r2.status_code == r3.status_code == 200
    assert r1.text == r2.text == r3.text
    mails = fresh(db, MailOutbox)
    assert [m.to_addr for m in mails] == [u.email]
    token = re.search(r"/reset/([\w-]+)", mails[0].body).group(1)
    assert "auth.password_reset_requested" in actions(db)
    assert client.get(f"/reset/{token}").status_code == 200
    bad = client.post(f"/reset/{token}", data={"new_password": "x", "confirm_password": "x"})
    assert bad.status_code == 400 and "nouveau lien" in bad.text
    r = client.post("/forgot", data={"email": u.email})
    token = re.search(r"/reset/([\w-]+)", fresh(db, MailOutbox)[-1].body).group(1)
    ok = client.post(f"/reset/{token}", data={"new_password": "Brand-New-Pass-9",
                                              "confirm_password": "Brand-New-Pass-9"},
                     follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/login"
    assert "auth.password_reset" in actions(db)
    reuse = client.post(f"/reset/{token}", data={"new_password": "Other-New-Pass-9",
                                                 "confirm_password": "Other-New-Pass-9"})
    assert reuse.status_code == 400
    assert login(client, u.email, "Brand-New-Pass-9").status_code == 303


def test_reset_rejects_inactive_user(client, db, make_user, settings):
    from app.security import create_reset_token
    u = mk(make_user)
    token = create_reset_token(db, u, settings)
    u.state = "suspended"
    db.commit()
    r = client.post(f"/reset/{token}", data={"new_password": "Brand-New-Pass-9",
                                             "confirm_password": "Brand-New-Pass-9"})
    assert r.status_code == 400 and "invalide ou expiré" in r.text


def test_suspended_user_session_rejected(client, db, make_user):
    admin = mk(make_user, role="Admin")
    u = mk(make_user, role="Admin")
    login(client, u.email)
    assert client.get("/", follow_redirects=False).status_code == 200
    users_svc.suspend(db, admin, u)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_idle_session_rejected_and_htmx_redirect(client, db, make_user, settings):
    u = mk(make_user)
    login(client, u.email)
    s = session_row(db)
    s.last_seen_at = utcnow() - timedelta(minutes=settings.session_idle_minutes + 1)
    db.commit()
    assert client.get("/", follow_redirects=False).status_code == 303
    r = client.get("/", headers={"HX-Request": "true"}, follow_redirects=False)
    assert r.headers["HX-Redirect"] == "/login"


def test_last_seen_throttled(client, db, make_user):
    u = mk(make_user)
    login(client, u.email)
    before = session_row(db).last_seen_at
    client.get("/")
    assert session_row(db).last_seen_at == before
    s = session_row(db)
    s.last_seen_at = before - timedelta(minutes=5)
    db.commit()
    client.get("/")
    assert session_row(db).last_seen_at > before - timedelta(minutes=1)


def test_require_permission_403_page(client, db, make_user):
    from fastapi import Depends
    from app.web.deps import require
    client.app.add_api_route("/_admin", lambda user=Depends(require("user.manage")): "ok")
    u = mk(make_user, role="Lecteur")
    login(client, u.email)
    r = client.get("/_admin")
    assert r.status_code == 403 and "text/html" in r.headers["content-type"]


def _req(host, xff=None):
    headers = {"x-forwarded-for": xff} if xff else {}
    return SimpleNamespace(client=SimpleNamespace(host=host), headers=headers)


def test_xff_only_trusted_from_proxy(settings):
    settings.trusted_proxies = ["10.0.0.0/8", "192.168.1.1"]
    # connexion directe : l'en-tête est ignoré
    assert client_ip(_req("203.0.113.9", "1.2.3.4"), settings) == "203.0.113.9"
    # depuis un proxy approuvé : première adresse non approuvée en partant de la droite
    assert client_ip(_req("10.1.1.1", "6.6.6.6, 1.2.3.4, 10.2.2.2"), settings) == "1.2.3.4"
    assert client_ip(_req("192.168.1.1", "1.2.3.4"), settings) == "1.2.3.4"
    assert client_ip(_req("10.1.1.1"), settings) == "10.1.1.1"
    assert client_ip(_req("10.1.1.1", "10.3.3.3"), settings) == "10.1.1.1"
    assert client_ip(_req("10.1.1.1", "garbage"), settings) == "10.1.1.1"
    settings.trusted_proxies = []
    assert client_ip(_req("10.1.1.1", "1.2.3.4"), settings) == "10.1.1.1"


def test_static_served_and_secure_cookie(client, make_user, settings):
    assert client.get("/static/htmx.min.js").status_code == 200
    assert client.get("/static/app.css").status_code == 200
    settings.cookie_secure = True
    u = mk(make_user)
    r = login(client, u.email)
    assert "Secure" in r.headers["set-cookie"]
