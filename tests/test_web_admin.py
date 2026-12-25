import re
from datetime import timedelta

from sqlalchemy import select

from app import policy
from app.audit import Actions
from app.models import (AuditLog, MailOutbox, Role, RolePermission, Scope, Session, Team,
                        TeamMember, User)
from app.security import session_handle
from app.timeutil import utcnow
from tests.test_web_entries import fresh, hx, login, mk

TEMP_RE = re.compile(r'<code id="temp-password">([^<]+)</code>')


def admin(make_user, **kw):
    return mk(make_user, role="Admin", **kw)


def role_id(db, name):
    try:
        return db.scalar(select(Role.id).where(Role.name == name))
    finally:
        db.commit()


def perms_of(db, name):
    try:
        rid = db.scalar(select(Role.id).where(Role.name == name))
        return set(db.scalars(select(RolePermission.permission).where(RolePermission.role_id == rid)))
    finally:
        db.commit()


def audit_rows(db, action=None):
    db.commit()
    try:
        stmt = select(AuditLog)
        if action:
            stmt = stmt.where(AuditLog.action == action)
        return list(db.scalars(stmt.execution_options(populate_existing=True)))
    finally:
        db.commit()


# ------------------------------------------------------------------ utilisateurs

def test_admin_create_user_shows_temp_password_once(client, db, make_user, make_team, settings):
    team = make_team()
    tok = login(client, admin(make_user))
    page = client.get("/admin/users")
    assert page.status_code == 200 and 'name="email"' in page.text
    r = client.post("/admin/users", data={
        "csrf_token": tok, "email": "New.User@Example.com", "name": "Nouvel Utilisateur",
        "role_id": str(role_id(db, "Contributeur")), "team_ids": [str(team.id)],
        "valid_until": "", "ttl_max_days": "", "can_permanent": ""})
    assert r.status_code == 200
    assert "no-store" in r.headers["cache-control"]
    temp = TEMP_RE.search(r.text).group(1)
    assert len(temp) >= 12
    # une seule fois : ni la liste, ni la fiche, ni l'URL
    assert temp not in client.get("/admin/users").text
    [new] = fresh(db, User, email="new.user@example.com")
    assert new.must_change_password
    assert temp not in client.get(f"/admin/users/{new.id}").text
    assert temp not in str(r.url)
    # appartenance demandée
    assert fresh(db, TeamMember, user_id=new.id)[0].team_id == team.id
    # mail de création en file, sans mot de passe
    mails = fresh(db, MailOutbox, to_addr="new.user@example.com")
    assert len(mails) == 1 and temp not in mails[0].body and temp not in mails[0].subject
    # jamais dans l'audit (base et JSONL)
    rows = audit_rows(db)
    assert any(a.action == Actions.USER_CREATED and a.target == "new.user@example.com" for a in rows)
    assert all(temp not in (a.details or "") and temp not in (a.target or "") for a in rows)
    assert temp not in (settings.log_dir / "audit.jsonl").read_text()


def test_create_user_invalid_input_rerenders_with_message(client, db, make_user):
    existing = mk(make_user)
    tok = login(client, admin(make_user))
    r = client.post("/admin/users", data={
        "csrf_token": tok, "email": existing.email, "name": "Doublon",
        "role_id": str(role_id(db, "Lecteur"))})
    assert r.status_code == 200
    assert "existe déjà" in r.text
    assert not TEMP_RE.search(r.text)


def test_responsable_cannot_access_admin_users(client, db, make_user, make_team):
    team = make_team()
    boss = mk(make_user, role="Responsable", teams=[team])
    target = mk(make_user, teams=[team])
    tok = login(client, boss)
    for url in ("/admin/users", f"/admin/users/{target.id}", "/admin/teams", "/admin/roles",
                "/status"):
        assert client.get(url).status_code == 403, url
    r = client.post("/admin/users", data={"csrf_token": tok, "email": "x@example.com",
                                          "name": "x", "role_id": "1"})
    assert r.status_code == 403
    assert client.post(f"/admin/users/{target.id}/suspend",
                       data={"csrf_token": tok}).status_code == 403
    html = client.get("/").text
    assert 'href="/admin/users"' not in html and 'href="/admin/roles"' not in html
    assert 'href="/admin/teams"' not in html and 'href="/status"' not in html
    # review.users : la page « Comptes à revoir » reste accessible
    assert 'href="/admin/user-reviews"' in html
    assert client.get("/admin/user-reviews").status_code == 200


def test_admin_user_page_never_shows_session_hash(client, db, make_user, settings):
    target = mk(make_user)
    sid = "f" * 64
    db.add(Session(id=sid, user_id=target.id, ip="10.9.8.7", csrf_token="x",
                   created_at=utcnow(), last_seen_at=utcnow()))
    db.commit()
    tok = login(client, admin(make_user))
    html = client.get(f"/admin/users/{target.id}").text
    assert sid not in html
    assert session_handle(sid, settings) in html and "10.9.8.7" in html
    r = client.post(f"/admin/users/{target.id}/revoke-sessions", data={"csrf_token": tok})
    assert r.status_code == 200 and sid not in r.text
    assert fresh(db, Session, id=sid)[0].revoked


def test_admin_reset_password_shows_temp_once(client, db, make_user):
    target = mk(make_user)
    tok = login(client, admin(make_user))
    r = client.post(f"/admin/users/{target.id}/reset-password", data={"csrf_token": tok})
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    temp = TEMP_RE.search(r.text).group(1)
    assert temp not in client.get(f"/admin/users/{target.id}").text
    assert fresh(db, User, id=target.id)[0].must_change_password
    rows = audit_rows(db, Actions.AUTH_PASSWORD_RESET_BY_ADMIN)
    assert len(rows) == 1 and temp not in (rows[0].details or "")
    assert all(temp not in m.body for m in fresh(db, MailOutbox))


def test_admin_user_actions(client, db, make_user, make_team):
    team = make_team()
    target = mk(make_user, failed_logins=3, locked_until=utcnow() + timedelta(minutes=5))
    tok = login(client, admin(make_user))
    base = f"/admin/users/{target.id}"
    assert client.post(f"{base}/unlock", data={"csrf_token": tok}).status_code == 200
    assert fresh(db, User, id=target.id)[0].locked_until is None
    r = client.post(f"{base}/update", data={"csrf_token": tok, "name": "Nouveau nom",
                                            "valid_until": "", "ttl_max_days": "5",
                                            "can_permanent": "0"})
    assert r.status_code == 200
    u = fresh(db, User, id=target.id)[0]
    assert (u.name, u.ttl_max_days, u.can_permanent) == ("Nouveau nom", 5, False)
    r = client.post(f"{base}/role", data={"csrf_token": tok,
                                          "role_id": str(role_id(db, "Lecteur"))})
    assert r.status_code == 200
    assert fresh(db, User, id=target.id)[0].role_id == role_id(db, "Lecteur")
    client.post(f"{base}/teams", data={"csrf_token": tok, "team_id": str(team.id)})
    assert fresh(db, TeamMember, user_id=target.id)
    client.post(f"{base}/scopes", data={"csrf_token": tok, "cidr": "10.50.0.0/24"})
    [scope] = fresh(db, Scope, user_id=target.id)
    client.post(f"{base}/scopes/{scope.id}/remove", data={"csrf_token": tok})
    assert not fresh(db, Scope, user_id=target.id)
    client.post(f"{base}/teams/{team.id}/remove", data={"csrf_token": tok})
    assert not fresh(db, TeamMember, user_id=target.id)
    r = client.post(f"{base}/suspend", data={"csrf_token": tok, "reason": "départ"})
    assert r.status_code == 200
    assert fresh(db, User, id=target.id)[0].state == "suspended"
    # erreur de saisie : message en 200
    r = client.post(f"{base}/suspend", data={"csrf_token": tok, "reason": ""})
    assert r.status_code == 200 and "Seul un compte actif" in r.text
    assert client.post(f"{base}/reactivate", data={"csrf_token": tok}).status_code == 200
    assert fresh(db, User, id=target.id)[0].state == "active"
    assert client.post(f"{base}/disable", data={"csrf_token": tok}).status_code == 200
    assert fresh(db, User, id=target.id)[0].state == "disabled"
    assert client.get("/admin/users?state=disabled").text.count(target.email) == 1
    assert target.email not in client.get("/admin/users?state=active").text


def test_admin_cannot_act_on_self_403(client, db, make_user):
    me = admin(make_user)
    tok = login(client, me)
    assert client.post(f"/admin/users/{me.id}/suspend",
                       data={"csrf_token": tok}).status_code == 403
    assert client.get("/admin/users/999999").status_code == 404


def test_admin_post_requires_csrf(client, db, make_user):
    target = mk(make_user)
    login(client, admin(make_user))
    assert client.post(f"/admin/users/{target.id}/suspend").status_code == 403
    assert fresh(db, User, id=target.id)[0].state == "active"


def test_user_list_query_count_is_bounded(client, db, make_user, make_team):
    from app import db as dbmod
    from tests.test_web_entries import count_queries
    team = make_team()
    tok = login(client, admin(make_user))
    assert tok
    for _ in range(3):
        mk(make_user, teams=[team])
    counts = []
    for n in (0, 10):
        for _ in range(n):
            mk(make_user, teams=[team])
        box, stop = count_queries(dbmod.engine)
        try:
            assert client.get("/admin/users").status_code == 200
        finally:
            stop()
        counts.append(box["n"])
    assert counts[1] == counts[0], counts


# ------------------------------------------------------------------- équipes

def test_teams_page(client, db, make_user):
    member = mk(make_user)
    tok = login(client, admin(make_user))
    assert client.get("/admin/teams").status_code == 200
    r = client.post("/admin/teams", data={"csrf_token": tok, "name": "Réseau",
                                          "ttl_max_days": "30", "can_permanent": "1"})
    assert r.status_code == 200
    [team] = fresh(db, Team, name="Réseau")
    assert (team.ttl_max_days, team.can_permanent) == (30, True)
    client.post(f"/admin/teams/{team.id}/members", data={"csrf_token": tok,
                                                         "email": member.email})
    assert fresh(db, TeamMember, team_id=team.id)
    r = client.post(f"/admin/teams/{team.id}/members", data={"csrf_token": tok,
                                                             "email": "nobody@example.com"})
    assert r.status_code == 200 and "Aucun compte" in r.text
    client.post(f"/admin/teams/{team.id}/scopes", data={"csrf_token": tok, "cidr": "10.20.0.0/16"})
    r = client.post(f"/admin/teams/{team.id}/scopes", data={"csrf_token": tok, "cidr": "nope"})
    assert r.status_code == 200 and "Périmètre invalide" in r.text
    [scope] = fresh(db, Scope, team_id=team.id)
    html = client.get("/admin/teams").text
    assert "10.20.0.0/16" in html and member.email in html
    client.post(f"/admin/teams/{team.id}/update", data={"csrf_token": tok, "name": "Réseau",
                                                        "ttl_max_days": "", "can_permanent": ""})
    t = fresh(db, Team, id=team.id)[0]
    assert (t.ttl_max_days, t.can_permanent) == (None, None)
    client.post(f"/admin/teams/{team.id}/scopes/{scope.id}/remove", data={"csrf_token": tok})
    client.post(f"/admin/teams/{team.id}/members/{member.id}/remove", data={"csrf_token": tok})
    assert not fresh(db, Scope, team_id=team.id) and not fresh(db, TeamMember, team_id=team.id)


# --------------------------------------------------------------------- rôles

def test_roles_grid_updates_and_audits(client, db, make_user):
    tok = login(client, admin(make_user))
    html = client.get("/admin/roles").text
    admin_id = role_id(db, "Admin")
    # Admin grisé : ses cases sont désactivées et il n'a pas de bouton d'enregistrement
    assert re.search(rf'form="role-{admin_id}"[^>]*disabled', html)
    assert f'id="role-{admin_id}"' not in html
    lecteur_before = perms_of(db, "Lecteur")
    cid = role_id(db, "Contributeur")
    wanted = ["entry.read", "entry.add", "log.read_own"]
    r = client.post(f"/admin/roles/{cid}", data={"csrf_token": tok, "perms": wanted})
    assert r.status_code == 200
    assert perms_of(db, "Contributeur") == set(wanted)
    assert perms_of(db, "Lecteur") == lecteur_before  # les autres rôles ne bougent pas
    rows = audit_rows(db, Actions.ROLE_UPDATED)
    assert len(rows) == 1 and rows[0].target == "Contributeur"
    assert "entry.manage_own" in rows[0].details
    # Admin verrouillé : message, pas de modification
    r = client.post(f"/admin/roles/{admin_id}", data={"csrf_token": tok, "perms": ["entry.read"]})
    assert r.status_code == 200 and "verrouillé" in r.text
    assert perms_of(db, "Admin") == set(policy.PERMISSIONS)
    # création d'un rôle
    r = client.post("/admin/roles", data={"csrf_token": tok, "name": "Observateur",
                                          "perms": ["entry.read", "system.status"]})
    assert r.status_code == 200
    assert perms_of(db, "Observateur") == {"entry.read", "system.status"}


def test_roles_grid_hierarchy_refusal_is_403(client, db, make_user):
    seed = mk(make_user)  # crée les rôles par défaut
    assert seed
    db.add(Role(name="Gestion des rôles", locked=False))
    db.flush()
    rid = db.scalar(select(Role.id).where(Role.name == "Gestion des rôles"))
    for p in ("entry.read", "role.manage"):
        db.add(RolePermission(role_id=rid, permission=p))
    db.commit()
    manager = mk(make_user, role="Gestion des rôles")
    tok = login(client, manager)
    assert client.get("/admin/roles").status_code == 200
    before = perms_of(db, "Lecteur")
    r = client.post(f"/admin/roles/{role_id(db, 'Lecteur')}",
                    data={"csrf_token": tok, "perms": ["entry.read", "user.manage"]})
    assert r.status_code == 403
    assert perms_of(db, "Lecteur") == before
    assert not audit_rows(db, Actions.ROLE_UPDATED)


# ----------------------------------------------------------- comptes à revoir

def test_user_reviews_lists_only_reviewable(client, db, make_user, make_team):
    team_a, team_b = make_team(), make_team()
    past = utcnow() - timedelta(days=1)
    boss = mk(make_user, role="Responsable", teams=[team_a],
              next_review_at=utcnow() + timedelta(days=30))
    mate = mk(make_user, teams=[team_a], next_review_at=past)
    mate2 = mk(make_user, teams=[team_a], next_review_at=past)
    stranger = mk(make_user, teams=[team_b], next_review_at=past)
    boss_admin = mk(make_user, role="Admin", teams=[team_a], next_review_at=past)
    not_due = mk(make_user, teams=[team_a], next_review_at=utcnow() + timedelta(days=10))
    tok = login(client, boss)
    html = client.get("/admin/user-reviews").text
    assert mate.email in html and mate2.email in html
    for u in (stranger, boss_admin, not_due):
        assert u.email not in html
    # Confirmer (HTMX) : la ligne est remplacée
    r = client.post(f"/admin/user-reviews/{mate.id}/confirm", headers=hx(tok))
    assert r.status_code == 200 and "<html" not in r.text and "Compte confirmé" in r.text
    u = fresh(db, User, id=mate.id)[0]
    assert u.next_review_at > utcnow() + timedelta(days=80) and u.last_reviewed_by_id == boss.id
    # Suspendre sans JavaScript : page complète
    r = client.post(f"/admin/user-reviews/{mate2.id}/suspend", data={"csrf_token": tok})
    assert r.status_code == 200 and "<html" in r.text
    assert fresh(db, User, id=mate2.id)[0].state == "suspended"
    # hors périmètre : 403
    assert client.post(f"/admin/user-reviews/{stranger.id}/confirm",
                       headers=hx(tok)).status_code == 403
    assert fresh(db, User, id=stranger.id)[0].last_reviewed_at is None


def test_user_reviews_forbidden_without_right(client, make_user):
    login(client, mk(make_user, role="Contributeur"))
    assert client.get("/admin/user-reviews").status_code == 403


# ------------------------------------------- user.manage sans team.manage (fix 1)

def user_manager(db, make_user):
    mk(make_user)  # rôles par défaut
    db.add(Role(name="Gestion des comptes", locked=False))
    db.flush()
    rid = db.scalar(select(Role.id).where(Role.name == "Gestion des comptes"))
    for p in ("entry.read", "user.manage"):
        db.add(RolePermission(role_id=rid, permission=p))
    db.commit()
    return mk(make_user, role="Gestion des comptes")


def test_user_manager_without_team_manage_cannot_assign_teams(client, db, make_user, make_team):
    team = make_team(scopes=["10.0.0.0/8"])
    tok = login(client, user_manager(db, make_user))
    assert 'name="team_ids"' not in client.get("/admin/users").text
    r = client.post("/admin/users", data={
        "csrf_token": tok, "email": "sneaky@example.com", "name": "x",
        "role_id": str(role_id(db, "Lecteur")), "team_ids": [str(team.id)]})
    assert r.status_code == 403
    assert not fresh(db, User, email="sneaky@example.com")
    assert not fresh(db, TeamMember, team_id=team.id)
    assert all(a.target != "sneaky@example.com" for a in audit_rows(db, Actions.USER_CREATED))
    # sans équipe : création permise
    r = client.post("/admin/users", data={
        "csrf_token": tok, "email": "ok@example.com", "name": "x",
        "role_id": str(role_id(db, "Lecteur"))})
    assert r.status_code == 200 and TEMP_RE.search(r.text)


def test_user_manager_cannot_assign_or_touch_admin(client, db, make_user):
    target = mk(make_user, role="Lecteur")
    boss = admin(make_user)
    tok = login(client, user_manager(db, make_user))
    admin_rid = str(role_id(db, "Admin"))
    r = client.post("/admin/users", data={"csrf_token": tok, "email": "esc@example.com",
                                          "name": "x", "role_id": admin_rid})
    assert r.status_code == 403 and not fresh(db, User, email="esc@example.com")
    r = client.post(f"/admin/users/{target.id}/role", data={"csrf_token": tok,
                                                            "role_id": admin_rid})
    assert r.status_code == 403
    assert fresh(db, User, id=target.id)[0].role_id == role_id(db, "Lecteur")
    r = client.post(f"/admin/users/{boss.id}/update", data={
        "csrf_token": tok, "name": "Pirate", "valid_until": "", "ttl_max_days": "",
        "can_permanent": ""})
    assert r.status_code == 403
    r = client.post(f"/admin/users/{boss.id}/reset-password", data={"csrf_token": tok})
    assert r.status_code == 403 and not TEMP_RE.search(r.text)
    u = fresh(db, User, id=boss.id)[0]
    assert u.name != "Pirate" and not u.must_change_password
    assert not audit_rows(db, Actions.AUTH_PASSWORD_RESET_BY_ADMIN)


def test_admin_os_permission_error_is_not_a_403(client, db, make_user, monkeypatch):
    from app.services import users as svc
    target = mk(make_user)
    tok = login(client, admin(make_user))

    def eacces(*a, **k):
        raise PermissionError(13, "Permission denied", "/srv/secret")
    monkeypatch.setattr(svc, "unlock", eacces)
    r = client.post(f"/admin/users/{target.id}/unlock", data={"csrf_token": tok})
    assert r.status_code == 200 and "Erreur système" in r.text and "/srv/secret" not in r.text


def test_admin_create_and_reset_hash_outside_transaction(client, db, make_user, settings,
                                                        monkeypatch):
    import app.security as sec
    from tests.test_web_auth import _probe
    tok = login(client, admin(make_user))
    lecteur = db.query(Role.id).filter_by(name="Lecteur").scalar()
    db.commit()
    res = _probe(monkeypatch, settings, [(sec, "hash_password")])
    r = client.post("/admin/users", data={"csrf_token": tok, "email": "argon@example.com",
                                          "name": "A", "role_id": str(lecteur)})
    assert r.status_code == 200 and "argon@example.com" in r.text
    target = fresh(db, User, email="argon@example.com")[0]
    r = client.post(f"/admin/users/{target.id}/reset-password", data={"csrf_token": tok})
    assert r.status_code == 200
    assert res == [True, True]
    mails = fresh(db, MailOutbox, to_addr="argon@example.com")
    assert len(mails) == 1
