import re
from datetime import timedelta
from types import SimpleNamespace

from app.models import AppState, AuditLog, MailOutbox, ResetToken, Session, User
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
    assert "Ajouter" in client.get("/").text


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
    mine, theirs = fresh(db, Session)
    assert mine.csrf_token != theirs.csrf_token
    r = client.post("/account/password", data={
        "csrf_token": mine.csrf_token, "current_password": PW,
        "new_password": "Another-Pass-77", "confirm_password": "Another-Pass-77"},
        follow_redirects=False)
    assert r.status_code == 303
    assert [s.revoked for s in fresh(db, Session)] == [False, True]
    assert client.get("/", follow_redirects=False).status_code == 200
    assert other.get("/", follow_redirects=False).status_code == 303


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
    db.query(AppState).delete()  # lève la limite d'un mail par compte et par 5 minutes
    db.commit()
    client.post("/forgot", data={"email": u.email})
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


def test_xff_trust_with_ipv4_mapped_peer(settings):
    settings.trusted_proxies = ["172.28.0.10/32"]
    # le proxy vu en IPv4 mappée (socket double pile) reste reconnu
    assert client_ip(_req("::ffff:172.28.0.10", "1.2.3.4"), settings) == "1.2.3.4"
    assert client_ip(_req("::ffff:203.0.113.9", "1.2.3.4"), settings) == "203.0.113.9"
    assert client_ip(_req("172.28.0.10", "::ffff:5.6.7.8"), settings) == "5.6.7.8"
    settings.trusted_proxies = []


def test_static_served_and_secure_cookie(client, make_user, settings):
    assert client.get("/static/htmx.min.js").status_code == 200
    assert client.get("/static/app.css").status_code == 200
    settings.cookie_secure = True
    u = mk(make_user)
    r = login(client, u.email)
    assert "Secure" in r.headers["set-cookie"]


# ------------------------------------------------------------ fix round 1

import sqlite3  # noqa: E402

from app import db as dbmod  # noqa: E402
from app.web.deps import RateLimiter  # noqa: E402


def _probe(monkeypatch, settings, targets):
    """Remplace verify/hash par des enveloppes qui tentent un BEGIN IMMEDIATE depuis une autre
    connexion : réussit seulement si aucune transaction n'est ouverte côté application."""
    results = []

    def wrap(real):
        def inner(*a, **k):
            c = sqlite3.connect(settings.data_dir / "wl.db", timeout=0, isolation_level=None)
            try:
                c.execute("BEGIN IMMEDIATE")
                c.execute("ROLLBACK")
                results.append(True)
            except sqlite3.OperationalError:
                results.append(False)
            finally:
                c.close()
            return real(*a, **k)
        return inner
    for mod, name in targets:
        monkeypatch.setattr(mod, name, wrap(getattr(mod, name)))
    return results


def test_login_argon_outside_transaction(client, make_user, settings, monkeypatch):
    import app.web.auth as web_auth
    u = mk(make_user)
    res = _probe(monkeypatch, settings, [(web_auth, "verify_password")])
    login(client, u.email, "mauvais")
    login(client, "nobody@example.com", "x")
    login(client, u.email)
    assert res == [True, True, True]


def test_password_change_argon_outside_transaction(client, db, make_user, settings, monkeypatch):
    import app.security as sec
    import app.web.auth as web_auth
    u = mk(make_user)
    login(client, u.email)
    csrf = session_row(db).csrf_token
    res = _probe(monkeypatch, settings, [(web_auth, "verify_password"), (sec, "verify_password"),
                                         (web_auth, "hash_password")])
    r = client.post("/account/password", data={
        "csrf_token": csrf, "current_password": PW,
        "new_password": "Another-Pass-77", "confirm_password": "Another-Pass-77"},
        follow_redirects=False)
    assert r.status_code == 303
    assert len(res) >= 3 and all(res)


def test_reset_argon_outside_transaction(client, db, make_user, settings, monkeypatch):
    import app.security as sec
    import app.web.auth as web_auth
    from app.security import create_reset_token
    u = mk(make_user)
    token = create_reset_token(db, u, settings)
    db.commit()
    res = _probe(monkeypatch, settings, [(sec, "verify_password"), (web_auth, "hash_password")])
    r = client.post(f"/reset/{token}", data={"new_password": "Brand-New-Pass-9",
                                             "confirm_password": "Brand-New-Pass-9"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert len(res) >= 2 and all(res)


def test_unknown_email_runs_one_dummy_verify(client, monkeypatch):
    import app.web.auth as web_auth
    calls = []
    real = web_auth.verify_password
    monkeypatch.setattr(web_auth, "verify_password",
                        lambda h, p: calls.append(h) or real(h, p))
    login(client, "nobody@example.com", "x")
    assert calls == [web_auth._DUMMY_HASH]


def test_login_bucket_counts_failures_only(client, make_user):
    u = mk(make_user)
    for _ in range(25):
        assert login(client, u.email).status_code == 303


def test_forgot_and_reset_rate_limited(client):
    for _ in range(20):
        assert client.post("/forgot", data={"email": "a@example.com"}).status_code == 200
    assert client.post("/forgot", data={"email": "a@example.com"}).status_code == 429
    bad = {"new_password": "x", "confirm_password": "y"}
    for _ in range(20):
        assert client.post("/reset/tok", data=bad).status_code == 400
    assert client.post("/reset/tok", data=bad).status_code == 429


def test_reset_revokes_sessions_and_unlocks(client, db, make_user, settings):
    from app.security import create_reset_token
    u = mk(make_user, failed_logins=3, locked_until=utcnow() + timedelta(minutes=10))
    token = create_reset_token(db, u, settings)
    db.add(Session(id="s1", user_id=u.id, csrf_token="c"))
    db.commit()
    r = client.post(f"/reset/{token}", data={"new_password": "Brand-New-Pass-9",
                                             "confirm_password": "Brand-New-Pass-9"},
                    follow_redirects=False)
    assert r.status_code == 303
    row = fresh(db, User, id=u.id)[0]
    assert row.failed_logins == 0 and row.locked_until is None
    assert fresh(db, Session, id="s1")[0].revoked is True


def test_origin_and_fetch_site_rejected(client, make_user):
    u = mk(make_user)
    for path in ("/login", "/forgot", "/reset/tok"):
        for hdr in ({"Origin": "http://evil.example"}, {"Origin": "null"},
                    {"Sec-Fetch-Site": "cross-site"}):
            r = client.post(path, data={"email": u.email, "password": PW}, headers=hdr)
            assert r.status_code == 403, (path, hdr)
    ok = client.post("/login", data={"email": u.email, "password": PW},
                     headers={"Origin": "http://localhost:8000", "Sec-Fetch-Site": "same-origin"},
                     follow_redirects=False)
    assert ok.status_code == 303


def test_forgot_audits_both_branches_and_throttles(client, db, make_user):
    u = mk(make_user)
    client.post("/forgot", data={"email": "nobody@example.com"})
    client.post("/forgot", data={"email": u.email})
    client.post("/forgot", data={"email": u.email})
    rows = [a for a in fresh(db, AuditLog) if a.action == "auth.password_reset_requested"]
    assert len(rows) == 3
    assert '"known": false' in rows[0].details and '"known": true' in rows[1].details
    assert len(fresh(db, MailOutbox)) == 1


def test_rate_limiter_bounds():
    rl = RateLimiter(limit=2, window_seconds=300, max_keys=3)
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a")
    for k in "bcd":
        rl.allow(k)
    assert len(rl._hits) == 3 and "a" not in rl._hits  # le plus ancien est évincé
    from app.web.deps import ip_key
    assert ip_key("2001:db8:1:2:aaaa::1") == ip_key("2001:db8:1:2:bbbb::9")
    assert ip_key("2001:db8:1:3::1") != ip_key("2001:db8:1:2::1")
    assert ip_key("1.2.3.4") == "1.2.3.4" and ip_key("testclient") == "testclient"


def test_xff_strips_port_and_brackets(settings):
    settings.trusted_proxies = ["10.0.0.0/8"]
    assert client_ip(_req("10.1.1.1", "1.2.3.4:5555"), settings) == "1.2.3.4"
    assert client_ip(_req("10.1.1.1", "[2001:db8::1]:443, 10.2.2.2"), settings) == "2001:db8::1"
    assert client_ip(_req("10.1.1.1", "[2001:db8::2]"), settings) == "2001:db8::2"


def test_htmx_errors_and_nav(client, db, make_user):
    from fastapi import Depends, Request
    from app.web.deps import current_user, require
    def nav_route(request: Request, u=Depends(current_user)):
        return request.state.nav
    client.app.add_api_route("/_nav", nav_route)
    client.app.add_api_route("/_adm", lambda u=Depends(require("user.manage")): "ok")
    u = mk(make_user, role="Lecteur")
    login(client, u.email)
    nav = client.get("/_nav").json()
    assert nav["entry.read"] is True and nav["user.manage"] is False
    r = client.get("/_adm", headers={"HX-Request": "true"})
    assert r.status_code == 403 and r.headers["HX-Retarget"] == "#banners"
    assert "Vous n" in r.text and "<html" not in r.text


# ------------------------------------------------------------ fix round 2

import threading  # noqa: E402
import time  # noqa: E402


def test_argon2_concurrency_bounded(monkeypatch):
    import app.security as sec
    lock = threading.Lock()
    state = {"now": 0, "peak": 0}

    def enter():
        with lock:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.05)
        with lock:
            state["now"] -= 1

    class FakeHasher:
        def verify(self, h, pw):
            enter()
            return True

        def hash(self, pw):
            enter()
            return "h"

    monkeypatch.setattr(sec, "_ph", FakeHasher())
    ts = [threading.Thread(target=(sec.verify_password, sec.hash_password)[i % 2],
                           args=(("h", "p") if i % 2 == 0 else ("p",))) for i in range(24)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert 1 <= state["peak"] <= 4


def test_login_burst_cannot_exceed_limit(client):
    codes = []

    def go():
        codes.append(login(client, "nobody@example.com", "x").status_code)

    ts = [threading.Thread(target=go) for _ in range(30)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(codes) == [401] * 20 + [429] * 10


def test_rate_limiter_acquire_refund():
    rl = RateLimiter(limit=2)
    assert rl.try_acquire("k") and rl.try_acquire("k") and not rl.try_acquire("k")
    rl.refund("k")
    assert rl.try_acquire("k")


def test_startup_warning_default_base_url(caplog):
    from app.config import Settings
    from app.main import warn_config
    with caplog.at_level("WARNING", logger="app.main"):
        warn_config(Settings(_env_file=None, cookie_secure=True))
    assert "APP_BASE_URL" in caplog.text
    caplog.clear()
    with caplog.at_level("WARNING", logger="app.main"):
        warn_config(Settings(_env_file=None, cookie_secure=True,
                             app_base_url="https://wl.example.org"))
    assert caplog.text == ""


def test_startup_warning_default_base_url_without_secure_cookie(caplog):
    from app.config import Settings
    from app.main import warn_config
    with caplog.at_level("WARNING", logger="app.main"):
        warn_config(Settings(_env_file=None, cookie_secure=False))
    assert "APP_BASE_URL" in caplog.text


def test_startup_refuses_default_or_short_secret_key(settings):
    import pytest
    from app.main import check_secret_key
    for bad in ("change-me", "trop-court", "x" * 31):
        with pytest.raises(RuntimeError, match="SECRET_KEY"):
            check_secret_key(settings.model_copy(update={"secret_key": bad}))
    check_secret_key(settings.model_copy(update={"secret_key": "x" * 32}))


def test_app_does_not_start_with_default_secret_key(settings):
    import pytest
    from fastapi.testclient import TestClient
    from app.main import create_app
    bad = settings.model_copy(update={"secret_key": "change-me"})
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        with TestClient(create_app(bad)):
            pass


def test_env_example_secret_key_placeholder_rejected(settings, monkeypatch):
    from pathlib import Path

    import pytest

    from app import main
    example = Path(__file__).resolve().parent.parent / ".env.example"
    value = next(line.split("=", 1)[1].strip() for line in example.read_text().splitlines()
                 if line.startswith("SECRET_KEY="))
    monkeypatch.setattr(main, "MIN_SECRET_KEY_LENGTH", 1)  # refus dû à la valeur, pas à la longueur
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        main.check_secret_key(settings.model_copy(update={"secret_key": value}))
    main.check_secret_key(settings.model_copy(update={"secret_key": "une-vraie-cle"}))
