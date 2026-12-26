import hashlib

import pytest
from fastapi.testclient import TestClient

from app import config, exporter
from app.audit import Actions
from app.models import AppState, AuditLog, Entry
from app.timeutil import utcnow
from tests.test_web_entries import fresh, login, mk


def set_state(db, **values):
    for key, value in values.items():
        key = key.replace("__", ".")
        row = db.get(AppState, key)
        if row is None:
            db.add(AppState(key=key, value=value))
        else:
            row.value = value
    db.commit()


def add_entry(db, make_user, value):
    author = make_user()
    db.add(Entry(value=value, ip_version=4, author_id=author.id, reason="t", kind="perm",
                 created_at=utcnow()))
    db.commit()


def block_file(db, settings, make_user):
    """Fichier cible contenant une ligne inconnue de la base : réconciliation bloquée."""
    add_entry(db, make_user, "10.0.0.1")
    path = settings.wl_output_dir / settings.wl_output_filename
    path.write_text("10.0.0.1\n192.0.2.77\n")
    db.commit()
    assert exporter.reconcile(db, settings).status == "blocked"
    return path


# ------------------------------------------------------------------ page État

def test_status_page_shows_state(client, db, make_user, settings):
    tok = login(client, mk(make_user, role="Auditeur"))
    assert tok
    db.commit()
    exporter.reconcile(db, settings)  # base vide : fichier de 0 octet
    set_state(db, feed__last_access_at=utcnow().isoformat())
    html = client.get("/status").text
    sha = hashlib.sha256(b"").hexdigest()
    assert sha[:12] in html and sha not in html
    assert "Le fichier est vide" in html
    assert "Dernier accès du pare-feu" in html
    assert "je confirme" not in html  # pas de system.force_overwrite


def test_force_overwrite_requires_confirmation(client, db, make_user, settings):
    path = block_file(db, settings, make_user)
    boss = mk(make_user, role="Admin")
    tok = login(client, boss)
    html = client.get("/status").text
    assert "192.0.2.77" in html and "je confirme" in html
    # sans la case : message, rien n'est écrit
    r = client.post("/status/force-overwrite", data={"csrf_token": tok})
    assert r.status_code == 200 and "Cochez" in r.text
    assert "192.0.2.77" in path.read_text()
    # sans CSRF : 403
    assert client.post("/status/force-overwrite", data={"confirm": "1"}).status_code == 403
    # sans la permission : 403
    client.cookies.clear()
    aud_tok = login(client, mk(make_user, role="Auditeur"))
    assert client.post("/status/force-overwrite",
                       data={"csrf_token": aud_tok, "confirm": "1"}).status_code == 403
    assert "192.0.2.77" in path.read_text()
    # avec la case
    client.cookies.clear()
    tok = login(client, boss)
    r = client.post("/status/force-overwrite", data={"csrf_token": tok, "confirm": "1"})
    assert r.status_code == 200
    assert path.read_text() == "10.0.0.1\n"
    rows = fresh(db, AuditLog, action=Actions.FILE_FORCE_OVERWRITE)
    assert len(rows) == 1 and rows[0].actor_id == boss.id
    assert not exporter.get_state(db)["file.blocked"]
    db.commit()


# --------------------------------------------------------------------- bandeau

def test_banner_on_blocked(client, db, make_user, settings):
    block_file(db, settings, make_user)
    login(client, mk(make_user, role="Admin"))
    html = client.get("/").text
    assert 'class="banner alert"' in html and "bloquée" in html and 'href="/status"' in html
    client.cookies.clear()
    login(client, mk(make_user))
    html = client.get("/").text
    assert 'class="banner alert"' in html and "Incident technique" in html
    assert "bloquée" not in html and 'href="/status"' not in html


def test_banner_on_mail_error_and_clear_state(client, db, make_user):
    login(client, mk(make_user, role="Auditeur"))
    assert 'class="banner alert"' not in client.get("/").text
    set_state(db, mail__last_error="SMTP non configuré", file__last_error="")
    html = client.get("/").text
    assert 'class="banner alert"' in html and "SMTP non configuré" in html


def test_banner_on_error_page(client, db, make_user):
    set_state(db, file__last_error="écriture impossible")
    login(client, mk(make_user, role="Lecteur"))
    r = client.get("/admin/users")
    assert r.status_code == 403 and "Incident technique" in r.text
    client.cookies.clear()
    r = client.get("/nulle-part")  # sans session : pas de bandeau, pas de plantage
    assert r.status_code == 404 and "Page introuvable" in r.text
    assert 'class="banner alert"' not in r.text


# ------------------------------------------------------------------------ flux

@pytest.fixture
def feed_client(settings, db):
    from app.main import create_app
    clients = []

    def _make(ip="10.1.2.3"):
        app = create_app(settings)
        app.dependency_overrides[config.get_settings] = lambda: settings
        c = TestClient(app, client=(ip, 50000))
        c.__enter__()
        clients.append(c)
        return c
    yield _make
    for c in clients:
        c.__exit__(None, None, None)


def enable_feed(settings, ips=("10.0.0.0/8",), token=""):
    settings.feed_enabled = True
    settings.feed_allowed_ips = list(ips)
    settings.feed_token = token


def write_feed(settings, text="198.51.100.9\n"):
    path = settings.wl_output_dir / settings.wl_output_filename
    path.write_text(text)
    return path


def test_feed_disabled_404(feed_client, settings):
    write_feed(settings)
    c = feed_client()
    assert c.get("/feed/whitelist.txt").status_code == 404
    enable_feed(settings)
    assert c.get("/feed/other.txt").status_code == 404
    assert c.get("/feed/..%2Fwl.db").status_code == 404
    assert c.get("/feed/whitelist.txt").status_code == 200


def test_feed_ip_and_token(feed_client, settings):
    write_feed(settings)
    enable_feed(settings, ips=["10.0.0.0/8", "2001:db8::/32", "not-a-cidr"], token="s3cret")
    inside, outside = feed_client("10.1.2.3"), feed_client("192.0.2.1")
    url = "/feed/whitelist.txt"
    assert outside.get(url, params={"token": "s3cret"}).status_code == 403
    assert inside.get(url).status_code == 403
    assert inside.get(url, params={"token": "wrong"}).status_code == 403
    assert inside.get(url, headers={"Authorization": "Bearer wrong"}).status_code == 403
    assert inside.get(url, params={"token": "s3cret"}).status_code == 200
    assert inside.get(url, headers={"Authorization": "Bearer s3cret"}).status_code == 200
    assert feed_client("2001:db8::5").get(url, params={"token": "s3cret"}).status_code == 200


def test_feed_empty_allowed_list_denies_all(feed_client, settings):
    write_feed(settings)
    enable_feed(settings, ips=[])
    assert feed_client("10.1.2.3").get("/feed/whitelist.txt").status_code == 403
    assert feed_client("127.0.0.1").get("/feed/whitelist.txt").status_code == 403


def test_feed_serves_disk_file(feed_client, settings, db):
    write_feed(settings, "198.51.100.9\n203.0.113.0/24\n")  # absent de la base
    enable_feed(settings)
    c = feed_client()
    db.commit()
    before = db.query(AuditLog).count()
    db.commit()
    r = c.get("/feed/whitelist.txt")
    assert r.status_code == 200
    assert r.content == b"198.51.100.9\n203.0.113.0/24\n"
    assert r.headers["content-type"] == "text/plain; charset=utf-8"
    assert r.headers["cache-control"] == "no-store"
    state = exporter.get_state(db)
    assert state["feed.last_access_at"] is not None
    assert db.query(AuditLog).count() == before  # pas d'audit
    db.commit()


def test_feed_missing_file_503(feed_client, settings):
    enable_feed(settings)
    c = feed_client()
    path = settings.wl_output_dir / settings.wl_output_filename
    if path.exists():
        path.unlink()
    assert c.get("/feed/whitelist.txt").status_code == 503


def test_feed_ipv4_mapped_peer_matches_ipv4_list(feed_client, settings):
    write_feed(settings)
    enable_feed(settings, ips=["10.0.0.0/8"])
    assert feed_client("::ffff:10.1.2.3").get("/feed/whitelist.txt").status_code == 200
    assert feed_client("::ffff:192.0.2.1").get("/feed/whitelist.txt").status_code == 403


def test_feed_xff_from_untrusted_peer_ignored(feed_client, settings):
    write_feed(settings)
    enable_feed(settings, ips=["10.0.0.0/8"])
    settings.trusted_proxies = ["172.28.0.10/32"]
    c = feed_client("192.0.2.1")
    assert c.get("/feed/whitelist.txt", headers={"X-Forwarded-For": "10.1.2.3"}).status_code == 403
    proxy = feed_client("::ffff:172.28.0.10")
    assert proxy.get("/feed/whitelist.txt",
                     headers={"X-Forwarded-For": "10.1.2.3"}).status_code == 200
    assert proxy.get("/feed/whitelist.txt",
                     headers={"X-Forwarded-For": "192.0.2.1"}).status_code == 403
    settings.trusted_proxies = []


def test_force_overwrite_always_logged_and_banner_fresh(client, db, make_user, settings):
    block_file(db, settings, make_user)
    boss = mk(make_user, role="Admin")
    tok = login(client, boss)
    r = client.post("/status/force-overwrite", data={"csrf_token": tok, "confirm": "1"})
    assert r.status_code == 200 and 'class="banner alert"' not in r.text
    # second forçage : fichier déjà à jour, la confirmation est quand même journalisée
    r = client.post("/status/force-overwrite", data={"csrf_token": tok, "confirm": "1"})
    assert "déjà à jour" in r.text
    rows = fresh(db, AuditLog, action=Actions.FILE_FORCE_OVERWRITE)
    assert len(rows) == 2 and all(x.actor_id == boss.id for x in rows)
    assert '"status": "unchanged"' in rows[-1].details and '"overwritten": 0' in rows[-1].details
    db.commit()
