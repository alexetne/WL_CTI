import ipaddress

from app import policy
from app.models import AuditLog, Entry, Role, RolePermission, Scope
from app.policy import (DEFAULT_ROLES, PERMISSIONS, can_manage_entry,
                        can_review_user, check_add, entry_responsibles,
                        is_last_active_admin, seed_roles, user_reviewers)


def net(s):
    return ipaddress.ip_network(s)


def perms(db, name):
    r = db.query(Role).filter_by(name=name).one()
    return {p.permission for p in db.query(RolePermission).filter_by(role_id=r.id)}


def test_default_roles_exact(db):
    seed_roles(db)
    seed_roles(db)  # idempotent
    assert perms(db, "Lecteur") == {"entry.read"}
    assert perms(db, "Contributeur") == {"entry.read", "entry.add", "entry.manage_own", "log.read_own"}
    assert perms(db, "Responsable") == {
        "entry.read", "entry.add", "entry.manage_own", "log.read_own", "entry.add_permanent",
        "entry.manage_team", "review.entries", "review.users", "log.read_team"}
    assert perms(db, "Auditeur") == {"entry.read", "log.read_all", "log.export", "system.status"}
    assert perms(db, "Admin") == set(PERMISSIONS) and len(PERMISSIONS) == 17
    assert DEFAULT_ROLES["Admin"] == set(PERMISSIONS)
    assert db.query(Role).filter_by(name="Admin").one().locked is True
    assert db.query(Role).filter_by(name="Lecteur").one().locked is False


def test_seed_does_not_modify_existing(db):
    db.add(Role(name="Lecteur"))
    db.commit()
    seed_roles(db)
    assert perms(db, "Lecteur") == set()


def test_empty_scope_denies_everything(make_user):
    u = make_user()
    d = check_add(u, net("10.0.0.1/32"), "temp", 1)
    assert not d.allowed and "hors de vos périmètres" in d.reason


def test_scope_union_team_and_personal(db, make_user, make_team):
    t = make_team(scopes=["10.20.0.0/16"])
    u = make_user(teams=[t])
    db.add(Scope(cidr="192.168.5.0/24", user_id=u.id))
    db.commit()
    assert check_add(u, net("10.20.1.1/32"), "temp", 1).allowed
    assert check_add(u, net("192.168.5.7/32"), "temp", 1).allowed
    d = check_add(u, net("10.30.0.5/32"), "temp", 1)
    assert not d.allowed
    assert "10.30.0.5 hors de vos périmètres" in d.reason and "10.20.0.0/16" in d.reason


def test_cidr_must_be_fully_inside(make_user, make_team):
    u = make_user(teams=[make_team(scopes=["10.20.0.0/16"])])
    assert not check_add(u, net("10.20.0.0/15"), "temp", 1).allowed
    assert check_add(u, net("10.20.4.0/24"), "temp", 1).allowed
    assert not check_add(u, net("::1/128"), "temp", 1).allowed


def test_ttl_max_most_permissive(make_user, make_team):
    t = make_team(scopes=["10.0.0.0/8"], ttl_max_days=30)
    u = make_user(teams=[t], ttl_max_days=7)
    assert policy.effective_ttl_max(u) == 30
    assert check_add(u, net("10.1.1.1/32"), "temp", 30).allowed
    assert not check_add(u, net("10.1.1.1/32"), "temp", 31).allowed
    free = make_user(teams=[make_team(scopes=["10.0.0.0/8"])])
    assert policy.effective_ttl_max(free) is None
    assert check_add(free, net("10.1.1.1/32"), "temp", 9999).allowed


def test_permanent_needs_permission_and_attribute(make_user, make_team):
    t = make_team(scopes=["10.0.0.0/8"])
    n = net("10.1.1.1/32")
    assert not check_add(make_user("Responsable", teams=[t]), n, "perm", None).allowed
    assert not check_add(make_user("Contributeur", teams=[t], can_permanent=True), n, "perm", None).allowed
    assert check_add(make_user("Responsable", teams=[t], can_permanent=True), n, "perm", 1).allowed
    t2 = make_team(scopes=["10.0.0.0/8"], can_permanent=True, ttl_max_days=1)
    assert check_add(make_user("Responsable", teams=[t2]), n, "perm", 999).allowed


def test_inactive_user_denied_everywhere(make_user, make_team):
    t = make_team(scopes=["10.0.0.0/8"])
    u = make_user("Admin", teams=[t], state="suspended")
    assert policy.permissions_of(u) == set() and not policy.has(u, "entry.read")
    assert not check_add(u, net("10.1.1.1/32"), "temp", 1).allowed


def test_manage_entry_own_team_all(make_user, make_team):
    t, other = make_team(), make_team()
    author = make_user("Contributeur", teams=[t])
    e = Entry(value="10.1.1.1", ip_version=4, author_id=author.id, team_id=t.id,
              reason="x", kind="temp")
    assert can_manage_entry(author, e)
    assert not can_manage_entry(make_user("Contributeur", teams=[t]), e)
    assert can_manage_entry(make_user("Responsable", teams=[t]), e)
    assert not can_manage_entry(make_user("Responsable", teams=[other]), e)
    assert can_manage_entry(make_user("Admin"), e)
    assert not can_manage_entry(make_user("Lecteur", teams=[t]), e)


def test_cannot_review_self(make_user, make_team):
    t = make_team()
    a = make_user("Admin")
    r = make_user("Responsable", teams=[t])
    m = make_user("Contributeur", teams=[t])
    assert not can_review_user(a, a) and not can_review_user(r, r)
    assert can_review_user(r, m) and can_review_user(a, m)
    assert not can_review_user(r, make_user("Contributeur", teams=[make_team()]))
    assert not can_review_user(m, r)
    assert not can_review_user(make_user("Admin", state="suspended"), m)


def test_can_read_log(make_user):
    log = AuditLog(actor_id=5, actor_label="x", action="a")
    assert policy.can_read_log(make_user("Auditeur"), log, set())
    assert policy.can_read_log(make_user("Responsable"), log, {5})
    assert not policy.can_read_log(make_user("Responsable"), log, {6})
    c = make_user("Contributeur")
    assert not policy.can_read_log(c, log, {5})
    assert policy.can_read_log(c, AuditLog(actor_id=c.id, actor_label="x", action="a"), set())


def test_entry_responsibles_fallback_admins(db, make_user, make_team):
    t = make_team()
    admin = make_user("Admin")
    make_user("Admin", state="suspended")
    e = Entry(value="10.1.1.1", ip_version=4, author_id=admin.id, team_id=t.id,
              reason="x", kind="temp")
    assert entry_responsibles(db, e) == [admin]
    resp = make_user("Responsable", teams=[t])
    make_user("Responsable", teams=[t], state="disabled")
    assert entry_responsibles(db, e) == [resp]


def test_user_reviewers_and_last_admin(db, make_user, make_team):
    t = make_team()
    admin = make_user("Admin")
    m = make_user("Contributeur", teams=[t])
    assert user_reviewers(db, m) == [admin]
    r = make_user("Responsable", teams=[t])
    assert user_reviewers(db, m) == [r]
    assert user_reviewers(db, r) == [admin]
    assert is_last_active_admin(db, admin)
    assert not is_last_active_admin(db, m)
    second = make_user("Admin")
    assert not is_last_active_admin(db, admin)
    second.state = "suspended"
    db.commit()
    assert is_last_active_admin(db, admin)
