import re
from datetime import timedelta

from app.models import AuditLog, Entry
from app.security import hash_password
from app.timeutil import utcnow

PW = "Correct-Horse-42"


def mk(make_user, **kw):
    kw.setdefault("password_hash", hash_password(PW))
    kw.setdefault("password_changed_at", utcnow())
    return make_user(**kw)


def login(client, user):
    r = client.post("/login", data={"email": user.email, "password": PW}, follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/")
    return re.search(r'hx-headers=\'\{"X-CSRF-Token": "([^"]+)"', page.text).group(1)


def hx(token):
    return {"HX-Request": "true", "X-CSRF-Token": token}


def entry(db, make_user, value="10.10.1.1", **kw):
    author = kw.pop("author", None) or make_user()
    e = Entry(value=value, ip_version=4 if "." in value else 6, author_id=author.id,
              reason="test", kind="temp", ttl_days=7, created_at=utcnow(),
              expires_at=utcnow() + timedelta(days=7), **kw)
    db.add(e)
    db.commit()
    return e


def fresh(db, model, **flt):
    db.commit()
    try:
        return db.query(model).populate_existing().filter_by(**flt).all()
    finally:
        db.commit()


def contributor(make_user, make_team, scopes=("10.10.0.0/16",), **tkw):
    team = make_team(scopes=scopes, **tkw)
    return mk(make_user, teams=[team]), team


def test_add_page_hides_perm_without_right(client, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    login(client, u)
    html = client.get("/").text
    assert 'name="values"' in html and 'name="reason"' in html and 'name="until"' in html
    assert 'value="perm"' not in html and 'name="team_id"' not in html
    assert re.search(r'value="7" checked', html)
    boss = mk(make_user, role="Responsable", can_permanent=True,
              teams=[make_team(scopes=["10.0.0.0/8"]), make_team()])
    client.cookies.clear()
    login(client, boss)
    html = client.get("/").text
    assert 'value="perm"' in html and 'name="team_id"' in html


def test_add_page_disables_chips_beyond_ttl_max(client, make_user, make_team):
    u, _ = contributor(make_user, make_team, ttl_max_days=10)
    login(client, u)
    html = client.get("/").text
    assert re.search(r'id="ttl-30" value="30" disabled', html)
    assert "Votre durée maximale est de 10 jours." in html
    assert not re.search(r'id="ttl-7" value="7" disabled', html)


def test_validate_returns_statuses(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    other = mk(make_user, email="auteur@example.com")
    entry(db, make_user, "10.10.5.5", author=other)
    tok = login(client, u)
    r = client.post("/validate", headers=hx(tok), data={
        "values": "10.10.1.1\n10.10.1.2/24\n10.10.5.5\nbanane\n192.168.0.1\n10.10.1.1",
        "ttl": "7"})
    assert r.status_code == 200
    t = r.text
    for icon in ("✅", "⚠️", "❌", "↺", "⛔"):
        assert icon in t
    assert "auteur@example.com" in t and "hors de vos périmètres" in t
    assert "2 seront ajoutées" in t
    assert db.query(Entry).count() == 1  # aucune écriture


def test_validate_caps_cover_warnings(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team, scopes=["10.0.0.0/8"])
    for i in range(8):
        entry(db, make_user, f"10.1.{i}.0/24")
    tok = login(client, u)
    r = client.post("/validate", headers=hx(tok), data={"values": "10.1.0.0/16", "ttl": "7"})
    assert r.text.count("couvre l&#39;entrée existante") == 5
    assert "et 3 autres." in r.text


def test_validate_custom_without_date_is_200_message(client, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    tok = login(client, u)
    r = client.post("/validate", headers=hx(tok), data={"values": "10.10.1.1", "ttl": "custom"})
    assert r.status_code == 200 and "date d&#39;expiration" in r.text


def test_post_entries_adds_and_writes_file(client, db, settings, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    tok = login(client, u)
    r = client.post("/entries", headers=hx(tok), data={
        "values": "10.10.1.1\n10.10.2.0/24\nnope", "ttl": "30", "reason": "incident 42"})
    assert r.status_code == 200
    assert "2 ajoutées" in r.text and 'id="add-zone"' in r.text
    assert re.search(r'<textarea[^>]*>\s*</textarea>', r.text)  # formulaire vidé
    assert re.search(r'value="30" checked', r.text)
    rows = fresh(db, Entry)
    assert sorted(e.value for e in rows) == ["10.10.1.1", "10.10.2.0/24"]
    assert all(e.ttl_days == 30 and e.reason == "incident 42" for e in rows)
    assert (settings.wl_output_dir / settings.wl_output_filename).read_text() == \
        "10.10.1.1\n10.10.2.0/24\n"
    assert fresh(db, AuditLog, action="entry.invalid")


def test_post_entries_without_js_rerenders_page(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    tok = login(client, u)
    r = client.post("/entries", data={"values": "10.10.1.1", "ttl": "7", "reason": "x",
                                      "csrf_token": tok})
    assert r.status_code == 200 and "<html" in r.text and "1 ajoutée" in r.text
    assert len(fresh(db, Entry)) == 1


def test_post_entries_missing_reason_keeps_input(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    tok = login(client, u)
    r = client.post("/entries", headers=hx(tok), data={"values": "10.10.1.1", "ttl": "7",
                                                       "reason": "  "})
    assert r.status_code == 200 and "Justification obligatoire" in r.text
    assert "10.10.1.1" in r.text and not fresh(db, Entry)


def test_search_ip_finds_containing_cidr(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    entry(db, make_user, "10.10.0.0/16")
    entry(db, make_user, "10.99.0.0/16")
    entry(db, make_user, "2001:db8::/32")
    login(client, u)
    t = client.get("/entries", params={"q": "10.10.4.4"}).text
    assert "10.10.0.0/16" in t and "10.99.0.0/16" not in t
    t = client.get("/entries", params={"q": "2001:db8::5"}).text
    assert "2001:db8::/32" in t and "10.10.0.0/16" not in t
    assert "Aucune entrée" in client.get("/entries", params={"q": "172.16.0.1"}).text


def test_search_text_author_reason_and_filters(client, db, make_user, make_team):
    u, team = contributor(make_user, make_team)
    a = entry(db, make_user, "10.10.1.1", author=u, team_id=team.id)
    b = entry(db, make_user, "10.10.2.2")
    b.reason = "migration%"
    perm = entry(db, make_user, "10.10.3.3", author=u)
    perm.kind, perm.expires_at, perm.ttl_days = "perm", None, None
    a.expires_at = utcnow() + timedelta(days=2)
    b.expires_at = utcnow() + timedelta(days=10)
    db.commit()
    login(client, u)
    get = lambda **p: client.get("/entries", params=p).text
    assert "10.10.2.2" in get(q="migration%") and "10.10.1.1" not in get(q="migration%")
    assert "10.10.1.1" in get(q=u.email) and "10.10.2.2" not in get(q=u.email)
    assert "10.10.3.3" in get(kind="perm") and "10.10.1.1" not in get(kind="perm")
    assert "10.10.2.2" not in get(mine="1")
    assert "10.10.1.1" in get(soon="1") and "10.10.2.2" not in get(soon="1")
    assert "10.10.1.1" in get(team=str(team.id)) and "10.10.2.2" not in get(team=str(team.id))


def test_pagination_100(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    author = mk(make_user)
    for i in range(105):
        db.add(Entry(value=f"10.20.{i}.1", ip_version=4, author_id=author.id, reason="r",
                     kind="temp", ttl_days=7, created_at=utcnow(),
                     expires_at=utcnow() + timedelta(days=7)))
    db.commit()
    login(client, u)
    p1 = client.get("/entries").text
    assert p1.count('<tr id="entry-') == 100 and "Page 1 sur 2" in p1
    assert client.get("/entries", params={"page": 2}).text.count('<tr id="entry-') == 5


def test_detail_shows_history_and_actions(client, db, make_user, make_team):
    u, team = contributor(make_user, make_team)
    tok = login(client, u)
    client.post("/entries", headers=hx(tok), data={"values": "10.10.1.1", "ttl": "7", "reason": "r"})
    e = fresh(db, Entry)[0]
    t = client.get(f"/entries/{e.id}").text
    assert "Historique" in t and "Ajoutée" in t and "Prolonger" in t
    assert client.get("/entries/9999").status_code == 404


def test_extend_returns_row(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    tok = login(client, u)
    e = entry(db, make_user, "10.10.1.1", author=u)
    before = e.expires_at
    r = client.post(f"/entries/{e.id}/extend", headers=hx(tok), data={"ttl": "30"})
    assert r.status_code == 200 and r.text.lstrip().startswith("<tr") and "Prolongée jusqu" in r.text
    assert fresh(db, Entry, id=e.id)[0].expires_at > before + timedelta(days=20)


def test_remove_requires_reason(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    tok = login(client, u)
    e = entry(db, make_user, "10.10.1.1", author=u)
    r = client.post(f"/entries/{e.id}/remove", headers=hx(tok), data={"reason": " "})
    assert r.status_code == 200 and "Motif obligatoire" in r.text
    assert fresh(db, Entry, id=e.id)[0].status == "active"
    r = client.post(f"/entries/{e.id}/remove", headers=hx(tok), data={"reason": "fini"})
    assert r.status_code == 200 and "Entrée retirée" in r.text and "Retirer</button>" not in r.text
    assert fresh(db, Entry, id=e.id)[0].status == "removed"


def test_cannot_act_on_other_team_entry_403(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    stranger = mk(make_user, teams=[make_team()])
    e = entry(db, make_user, "10.10.1.1", author=stranger, team_id=stranger.id)
    p = entry(db, make_user, "10.10.1.2", author=stranger, team_id=stranger.id)
    p.kind, p.expires_at, p.next_review_at = "perm", None, utcnow() - timedelta(days=1)
    db.commit()
    tok = login(client, u)
    for path, data, target in (("remove", {"reason": "x"}, e), ("extend", {}, e),
                               ("review", {}, p)):
        r = client.post(f"/entries/{target.id}/{path}", headers=hx(tok), data=data)
        assert r.status_code == 403, path
    assert fresh(db, Entry, id=e.id)[0].status == "active"
    t = client.get(f"/entries/{e.id}").text
    assert "Retirer" not in t and "Prolonger" not in t


def test_review_confirm_from_todo(client, db, make_user, make_team):
    team = make_team(scopes=["10.0.0.0/8"], can_permanent=True)
    boss = mk(make_user, role="Responsable", teams=[team])
    e = entry(db, make_user, "10.10.1.1", author=boss, team_id=team.id)
    e.kind, e.expires_at, e.ttl_days = "perm", None, None
    e.next_review_at = utcnow() - timedelta(days=1)
    db.commit()
    tok = login(client, boss)
    t = client.get("/todo").text
    assert "Confirmer" in t and "10.10.1.1" in t
    r = client.post(f"/entries/{e.id}/review", headers=hx(tok))
    assert "Revue confirmée" in r.text and "Confirmer</button>" not in r.text
    assert fresh(db, Entry, id=e.id)[0].next_review_at > utcnow() + timedelta(days=80)


def test_todo_badge_count(client, db, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    e = entry(db, make_user, "10.10.1.1", author=u)
    e.expires_at = utcnow() + timedelta(days=1)
    db.commit()
    login(client, u)
    for path in ("/", "/entries", "/todo"):
        assert "À traiter <span class=\"badge\">(1)</span>" in client.get(path).text
    other = mk(make_user)
    client.cookies.clear()
    login(client, other)
    assert 'class="badge"' not in client.get("/").text


def test_reader_cannot_add_but_reads(client, db, make_user):
    r = mk(make_user, role="Lecteur")
    tok = login(client, r)
    assert "pas le droit d'ajouter" in client.get("/").text
    assert client.post("/validate", headers=hx(tok), data={"values": "10.1.1.1"}).status_code == 403
    assert client.get("/entries").status_code == 200
    e = entry(db, make_user, "10.10.1.1")
    assert "Aucun historique visible" in client.get(f"/entries/{e.id}").text


def test_post_requires_csrf(client, make_user, make_team):
    u, _ = contributor(make_user, make_team)
    login(client, u)
    r = client.post("/entries", data={"values": "10.10.1.1", "reason": "x"})
    assert r.status_code == 403
