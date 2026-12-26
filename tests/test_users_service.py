import json
import logging
from datetime import timedelta

import pytest

from app import policy, security
from app.audit import Actions
from app.models import AuditLog, Role, RolePermission, Scope, Session, TeamMember, User
from app.services import users as svc
from app.timeutil import utcnow


def _role(db, name):
    return db.query(Role).filter_by(name=name).one()


def _last(db, action):
    row = db.query(AuditLog).filter_by(action=action).order_by(AuditLog.id.desc()).first()
    assert row is not None, action
    return row, json.loads(row.details or "{}")


def _session(db, user, sid="s1"):
    db.add(Session(id=sid, user_id=user.id, csrf_token="x"))
    db.commit()


@pytest.fixture
def admin(make_user):
    return make_user("Admin")


def test_create_user_temp_password_must_change(db, settings, admin, make_user):
    make_user("Contributeur")
    team = svc.create_team(db, admin, name="SOC")
    role = _role(db, "Contributeur")
    u, temp = svc.create_user(db, admin, email="  Bob@Example.COM ", name="Bob",
                              role_id=role.id, team_ids=[team.id], ip="1.1.1.1")
    assert u.email == "bob@example.com"
    assert u.must_change_password is True
    assert security.verify_password(u.password_hash, temp)
    assert not security.check_password_policy(db, None, temp, settings)
    delta = u.next_review_at - utcnow()
    assert timedelta(days=settings.user_review_interval_days - 1) < delta <= timedelta(
        days=settings.user_review_interval_days)
    assert policy.team_ids_of(u) == [team.id]
    row, d = _last(db, Actions.USER_CREATED)
    assert row.source_ip == "1.1.1.1" and "password" not in row.details
    assert temp not in row.details and u.password_hash not in row.details
    with pytest.raises(ValueError):
        svc.create_user(db, admin, email="BOB@example.com", name="x", role_id=role.id)
    with pytest.raises(ValueError):
        svc.create_user(db, admin, email="z@example.com", name="x", role_id=9999)
    with pytest.raises(ValueError):
        svc.create_user(db, admin, email="z@example.com", name="x", role_id=role.id,
                        team_ids=[9999])


def test_permissions_required(db, make_user):
    contrib = make_user("Contributeur")
    with pytest.raises(PermissionError):
        svc.create_user(db, contrib, email="a@b.c", name="a", role_id=contrib.role_id)
    with pytest.raises(PermissionError):
        svc.create_team(db, contrib, name="X")
    with pytest.raises(PermissionError):
        svc.create_role(db, contrib, "R", ["entry.read"])
    with pytest.raises(PermissionError):
        svc.suspend(db, contrib, contrib, "x")


def test_last_admin_cannot_be_suspended_or_demoted(db, admin, make_user):
    lecteur = _role(db, "Lecteur")
    # pas d'auto-administration : refus de principe, même pour le dernier admin
    for call in (lambda: svc.suspend(db, admin, admin, "manuel"),
                 lambda: svc.disable(db, admin, admin),
                 lambda: svc.set_role(db, admin, admin, lecteur.id)):
        with pytest.raises(PermissionError):
            call()
    # protection du dernier admin (défense en profondeur, indépendante de l'acteur)
    for call in (lambda: svc._suspend(db, admin, admin, "x", None),
                 lambda: svc._protect_last_admin(db, admin, "rétrograder")):
        with pytest.raises(ValueError):
            call()
    assert admin.state == "active"
    other = make_user("Admin")
    svc.suspend(db, admin, other, "manuel")
    assert other.state == "suspended"
    svc.reactivate(db, admin, other)
    svc.set_role(db, admin, other, lecteur.id)
    assert other.role_id == lecteur.id


def test_suspend_revokes_sessions(db, admin, make_user):
    u = make_user()
    _session(db, u)
    svc.suspend(db, admin, u, "motif libre")
    db.refresh(u)
    assert u.state == "suspended" and u.suspension_reason == "motif libre"
    assert db.get(Session, "s1").revoked is True
    u2 = make_user()
    _session(db, u2, "s2")
    svc.disable(db, admin, u2)
    assert u2.state == "disabled" and db.get(Session, "s2").revoked is True


def test_reactivate_unlock_and_reset_password(db, settings, admin, make_user):
    u = make_user(state="suspended", suspension_reason="inactivité", failed_logins=5,
                  locked_until=utcnow() + timedelta(minutes=5))
    svc.reactivate(db, admin, u)
    assert (u.state, u.suspension_reason, u.failed_logins, u.locked_until) == (
        "active", None, 0, None)
    assert u.next_review_at > utcnow() + timedelta(days=settings.user_review_interval_days - 1)
    dis = make_user(state="disabled")
    svc.reactivate(db, admin, dis)
    assert dis.state == "active"
    u.failed_logins, u.locked_until = 3, utcnow()
    db.commit()
    svc.unlock(db, admin, u)
    assert u.failed_logins == 0 and u.locked_until is None
    _last(db, Actions.USER_UNLOCKED)
    _session(db, u)
    temp = svc.admin_reset_password(db, admin, u)
    assert security.verify_password(u.password_hash, temp)
    assert u.must_change_password is True and db.get(Session, "s1").revoked is True
    row, _ = _last(db, Actions.AUTH_PASSWORD_RESET_BY_ADMIN)
    assert temp not in row.details and u.password_hash not in row.details
    _session(db, u, "s3")
    assert svc.revoke_sessions(db, admin, u) == 1
    _last(db, Actions.USER_SESSIONS_REVOKED)


def test_update_user_audit_before_after(db, admin, make_user):
    u = make_user(name="Old")
    svc.update_user(db, admin, u, name="New", ttl_max_days=5)
    _, d = _last(db, Actions.USER_UPDATED)
    assert d == {"before": {"name": "Old", "ttl_max_days": None},
                 "after": {"name": "New", "ttl_max_days": 5}}
    with pytest.raises(ValueError):
        svc.update_user(db, admin, u, email="x@y.z")


def test_responsable_reviews_only_team_members_not_self(db, make_user, make_team, admin):
    t = make_team()
    resp = make_user("Responsable", teams=[t])
    member = make_user("Contributeur", teams=[t])
    outsider = make_user("Contributeur")
    with pytest.raises(PermissionError):
        svc.review_user(db, resp, resp, keep=True)
    with pytest.raises(PermissionError):
        svc.review_user(db, resp, outsider, keep=True)
    svc.review_user(db, resp, member, keep=True)
    assert member.last_reviewed_by_id == resp.id and member.last_reviewed_at is not None
    assert member.next_review_at > utcnow() + timedelta(days=89)
    _last(db, Actions.USER_REVIEWED)
    svc.review_user(db, resp, member, keep=False)
    assert member.state == "suspended" and member.suspension_reason == "revue"
    with pytest.raises(PermissionError):
        svc.review_user(db, admin, admin, keep=True)


def test_overdue_review_suspends(db, settings, make_user):
    now = utcnow()
    due = make_user(next_review_at=now - timedelta(days=1))
    late = make_user(next_review_at=now - timedelta(days=15))
    sess_user = make_user(next_review_at=now - timedelta(days=30))
    ok = make_user(next_review_at=now + timedelta(days=5))
    _session(db, sess_user)
    assert {u.user_id for u in svc.users_review_due(db)} == {due.id, late.id, sess_user.id}
    assert svc.suspend_overdue_reviews(db, settings) == 2
    from app import db as dbmod
    with dbmod.SessionLocal() as fresh:  # le commit a bien eu lieu
        assert fresh.get(User, late.id).state == "suspended"
        assert fresh.get(User, due.id).state == "active"
    db.refresh(due)
    assert due.state == "active" and ok.state == "active"
    assert late.state == "suspended" and late.suspension_reason == "revue non faite"
    assert db.get(Session, "s1").revoked is True
    row, _ = _last(db, Actions.USER_SUSPENDED)
    assert row.actor_id is None


def test_inactivity_suspends_never_logged_uses_created_at(db, settings, make_user):
    old = utcnow() - timedelta(days=settings.inactivity_suspend_days + 1)
    never = make_user(created_at=old)
    stale = make_user(created_at=old, last_login_at=old)
    fresh_login = make_user(created_at=old, last_login_at=utcnow() - timedelta(days=1))
    new = make_user()
    assert svc.suspend_inactive(db, settings) == 2
    assert never.state == "suspended" and never.suspension_reason == "inactivité"
    assert stale.state == "suspended"
    assert fresh_login.state == "active" and new.state == "active"


def test_valid_until_suspends(db, make_user):
    expired = make_user(valid_until=utcnow() - timedelta(hours=1))
    future = make_user(valid_until=utcnow() + timedelta(days=1))
    assert svc.suspend_expired_accounts(db) == 1
    assert expired.suspension_reason == "expiration" and future.state == "active"


def test_jobs_skip_last_active_admin(db, settings, make_user):
    old = utcnow() - timedelta(days=500)
    a1 = make_user("Admin", created_at=old)
    a2 = make_user("Admin", created_at=old)
    assert svc.suspend_inactive(db, settings) == 1  # le second devient le dernier
    assert {a1.state, a2.state} == {"active", "suspended"}
    sole = a1 if a1.state == "active" else a2
    sole.valid_until = utcnow() - timedelta(days=1)
    sole.next_review_at = old
    db.commit()
    # règle : le dernier compte admin d'état « active » est protégé, même expiré
    assert svc.suspend_overdue_reviews(db, settings) == 0
    assert svc.suspend_expired_accounts(db) == 0
    assert sole.state == "active"


def test_jobs_skip_sole_active_admin_overdue(db, settings, make_user):
    old = utcnow() - timedelta(days=500)
    a = make_user("Admin", next_review_at=old)
    assert svc.suspend_overdue_reviews(db, settings) == 0
    assert a.state == "active"


def test_role_update_rejects_unknown_permission(db, admin):
    with pytest.raises(ValueError):
        svc.create_role(db, admin, "Bad", ["entry.read", "nope"])
    role = svc.create_role(db, admin, "Custom", ["entry.read"])
    with pytest.raises(ValueError):
        svc.update_role(db, admin, role, perms=["entry.read", "nope"])
    with pytest.raises(ValueError):
        svc.create_role(db, admin, "Custom", [])


def test_locked_admin_role_not_editable(db, admin):
    with pytest.raises(ValueError):
        svc.update_role(db, admin, _role(db, "Admin"), perms=["entry.read"])
    assert policy.has(admin, "user.manage")


def test_audit_contains_before_after_on_role_change(db, admin):
    role = svc.create_role(db, admin, "Custom", ["entry.read"])
    svc.update_role(db, admin, role, perms=["entry.read", "entry.add"], name="Custom2")
    row, d = _last(db, Actions.ROLE_UPDATED)
    assert d["before"] == {"name": "Custom", "permissions": ["entry.read"]}
    assert d["after"] == {"name": "Custom2", "permissions": ["entry.add", "entry.read"]}
    assert row.target == "Custom2"
    assert {p for (p,) in db.query(RolePermission.permission).filter_by(role_id=role.id)} == {
        "entry.read", "entry.add"}


def test_update_role_cannot_remove_last_admin(db, make_user):
    seed = make_user("Admin")
    custom = svc.create_role(db, seed, "Quasi", list(policy.PERMISSIONS))
    holder = make_user("Lecteur")
    svc.set_role(db, seed, holder, custom.id)
    svc.set_role(db, holder, seed, _role(db, "Lecteur").id)  # holder est l'unique admin actif
    assert policy.is_last_active_admin(db, holder)
    with pytest.raises(ValueError):
        svc.update_role(db, holder, custom, perms=["entry.read", "role.manage"])
    assert policy.has(holder, "user.manage")


def test_teams_members_scopes(db, admin, make_user, make_team):
    team = svc.create_team(db, admin, name="Réseau", ttl_max_days=10)
    with pytest.raises(ValueError):
        svc.create_team(db, admin, name="Réseau")
    svc.update_team(db, admin, team, can_permanent=True)
    _, d = _last(db, Actions.TEAM_UPDATED)
    assert d == {"before": {"can_permanent": None}, "after": {"can_permanent": True}}
    u = make_user()
    svc.add_member(db, admin, team, u)
    with pytest.raises(ValueError):
        svc.add_member(db, admin, team, u)
    assert policy.team_ids_of(u) == [team.id]
    svc.remove_member(db, admin, team, u)
    assert db.query(TeamMember).count() == 0
    with pytest.raises(ValueError):
        svc.remove_member(db, admin, team, u)
    s = svc.add_scope(db, admin, cidr="10.1.2.3/24", team_id=team.id)
    assert s.cidr == "10.1.2.0/24"
    svc.add_scope(db, admin, cidr="10.9.9.9/32", user_id=u.id)
    assert db.query(Scope).filter_by(user_id=u.id).one().cidr == "10.9.9.9"
    with pytest.raises(ValueError):
        svc.add_scope(db, admin, cidr="pas une ip", team_id=team.id)
    with pytest.raises(ValueError):
        svc.add_scope(db, admin, cidr="10.1.2.0/24", team_id=team.id)
    with pytest.raises(ValueError):
        svc.add_scope(db, admin, cidr="10.0.0.0/8")
    with pytest.raises(ValueError):
        svc.add_scope(db, admin, cidr="10.0.0.0/8", team_id=team.id, user_id=u.id)
    svc.remove_scope(db, admin, s)
    _last(db, Actions.SCOPE_REMOVED)
    assert db.query(Scope).filter_by(team_id=team.id).count() == 0


def test_bootstrap_idempotent(db, settings, make_user, caplog):
    assert svc.bootstrap_admin(db, settings) is None  # variables absentes
    settings.bootstrap_admin_email = " Root@Example.com "
    settings.bootstrap_admin_password = "faible"
    with caplog.at_level(logging.WARNING, logger="app.users"):
        admin = svc.bootstrap_admin(db, settings)
    assert "politique" in caplog.text and "faible" not in caplog.text
    # mot de passe hors politique : changement imposé dès la première connexion
    assert admin.email == "root@example.com" and admin.must_change_password is True
    assert admin.role_id == _role(db, "Admin").id
    assert security.verify_password(admin.password_hash, "faible")
    _last(db, Actions.USER_CREATED)
    assert svc.bootstrap_admin(db, settings) is None
    assert db.query(User).count() == 1


def test_bootstrap_promotes_existing_user(db, settings, make_user):
    u = make_user("Lecteur", email="root@example.com", state="suspended",
                  suspension_reason="inactivité")
    settings.bootstrap_admin_email = "root@example.com"
    settings.bootstrap_admin_password = "UnMotDePasseSolide123"
    got = svc.bootstrap_admin(db, settings)
    assert got.id == u.id and db.query(User).count() == 1
    assert u.state == "active" and u.role_id == _role(db, "Admin").id
    assert u.suspension_reason is None
    row, d = _last(db, Actions.USER_REACTIVATED)
    assert d["before"]["role"] == "Lecteur" and d["after"]["role"] == "Admin"


# ---------------------------------------------------------------- fix round 1

def test_user_manage_only_cannot_escalate(db, admin, make_user):
    mgr_role = svc.create_role(db, admin, "GestUsers", ["entry.read", "user.manage"])
    mgr = make_user("GestUsers")
    other = make_user("Lecteur")
    admin_role = _role(db, "Admin")
    with pytest.raises(PermissionError):
        svc.set_role(db, mgr, mgr, mgr_role.id)
    with pytest.raises(PermissionError):
        svc.set_role(db, mgr, mgr, admin_role.id)
    with pytest.raises(PermissionError):
        svc.set_role(db, mgr, other, admin_role.id)
    with pytest.raises(PermissionError):
        svc.create_user(db, mgr, email="x@y.z", name="x", role_id=admin_role.id)
    with pytest.raises(PermissionError):
        svc.admin_reset_password(db, mgr, admin)
    for call in (lambda: svc.suspend(db, mgr, admin, "x"), lambda: svc.disable(db, mgr, admin),
                 lambda: svc.unlock(db, mgr, admin), lambda: svc.revoke_sessions(db, mgr, admin),
                 lambda: svc.update_user(db, mgr, admin, name="x"),
                 lambda: svc.suspend(db, mgr, mgr, "x")):
        with pytest.raises(PermissionError):
            call()
    svc.set_role(db, mgr, other, mgr_role.id)  # rôle de son niveau : autorisé
    assert other.role_id == mgr_role.id


def test_role_manage_only_cannot_grant_itself(db, admin, make_user):
    svc.create_role(db, admin, "GestRoles", ["entry.read", "role.manage"])
    holder = make_user("GestRoles")
    mine = _role(db, "GestRoles")
    with pytest.raises(PermissionError):
        svc.update_role(db, holder, mine, perms=["entry.read", "role.manage", "user.manage"])
    with pytest.raises(PermissionError):
        svc.update_role(db, holder, mine, name="Autre")
    with pytest.raises(PermissionError):
        svc.create_role(db, holder, "Gros", ["user.manage"])
    svc.create_role(db, holder, "Petit", ["entry.read"])


def test_team_manage_only_cannot_self_grant(db, admin, make_user, make_team):
    svc.create_role(db, admin, "GestEquipes", ["entry.read", "team.manage"])
    holder = make_user("GestEquipes")
    team = make_team()
    own = make_team()
    svc.add_member(db, admin, own, holder)
    with pytest.raises(PermissionError):
        svc.add_member(db, holder, team, holder)
    with pytest.raises(PermissionError):
        svc.add_scope(db, holder, cidr="10.0.0.0/8", user_id=holder.id)
    with pytest.raises(PermissionError):
        svc.add_scope(db, holder, cidr="10.0.0.0/8", team_id=own.id)
    svc.add_scope(db, holder, cidr="10.0.0.0/8", team_id=team.id)
    svc.add_scope(db, admin, cidr="10.1.0.0/16", user_id=admin.id)  # tout-puissant


def test_non_managers_get_permission_error(db, make_user, make_team):
    c = make_user("Contributeur")
    t = make_team()
    v = make_user("Lecteur")
    for call in (lambda: svc.set_role(db, c, v, c.role_id), lambda: svc.disable(db, c, v),
                 lambda: svc.admin_reset_password(db, c, v), lambda: svc.unlock(db, c, v),
                 lambda: svc.reactivate(db, c, v), lambda: svc.update_team(db, c, t, name="x"),
                 lambda: svc.add_member(db, c, t, v),
                 lambda: svc.add_scope(db, c, cidr="10.0.0.0/8", team_id=t.id),
                 lambda: svc.update_role(db, c, _role(db, "Lecteur"), name="z")):
        with pytest.raises(PermissionError):
            call()
    assert not db.in_transaction()


def test_reactivate_disabled_needs_all_permissions(db, admin, make_user):
    svc.create_role(db, admin, "GestUsers", ["entry.read", "user.manage"])
    mgr = make_user("GestUsers")
    dis = make_user("Lecteur", state="disabled")
    with pytest.raises(PermissionError):
        svc.reactivate(db, mgr, dis)
    susp = make_user("Lecteur", state="suspended")
    svc.reactivate(db, mgr, susp)
    svc.reactivate(db, admin, dis)
    assert dis.state == "active"


def test_reactivate_with_expired_valid_until(db, admin, make_user):
    u = make_user(state="suspended", valid_until=utcnow() - timedelta(days=1))
    with pytest.raises(ValueError):
        svc.reactivate(db, admin, u)
    with pytest.raises(ValueError):
        svc.reactivate(db, admin, u, valid_until=utcnow() - timedelta(hours=1))
    svc.reactivate(db, admin, u, valid_until=utcnow() + timedelta(days=10))
    assert u.state == "active" and u.valid_until > utcnow() and u.reactivated_at is not None
    assert svc.suspend_expired_accounts(db) == 0


def test_reactivation_not_undone_by_inactivity_job(db, settings, admin, make_user):
    old = utcnow() - timedelta(days=settings.inactivity_suspend_days + 30)
    u = make_user(state="suspended", created_at=old, last_login_at=old)
    svc.reactivate(db, admin, u)
    assert svc.suspend_inactive(db, settings) == 0 and u.state == "active"


def test_auto_suspend_isolates_failures(db, settings, make_user, monkeypatch, caplog):
    old = utcnow() - timedelta(days=500)
    bad = make_user(created_at=old)
    good = make_user(created_at=old)
    real = svc._suspend

    def flaky(db_, actor, user, reason, ip):
        if user.id == bad.id:
            raise RuntimeError("boom")
        return real(db_, actor, user, reason, ip)
    monkeypatch.setattr(svc, "_suspend", flaky)
    assert svc.suspend_inactive(db, settings) == 1
    assert good.state == "suspended" and bad.state == "active"
    assert "boom" in caplog.text


def test_no_transaction_left_open(db, admin, make_user):
    u = make_user()
    svc.update_user(db, admin, u, name=u.name)  # sans effet
    assert not db.in_transaction()
    with pytest.raises(ValueError):
        svc.create_team(db, admin, name="  ")
    assert not db.in_transaction()


def test_add_scope_audit_keeps_raw_when_normalised(db, admin, make_team):
    t = make_team()
    svc.add_scope(db, admin, cidr=" 10.1.2.3/24 ", team_id=t.id)
    _, d = _last(db, Actions.SCOPE_ADDED)
    assert d["after"]["raw"] == "10.1.2.3/24" and d["after"]["cidr"] == "10.1.2.0/24"
    svc.add_scope(db, admin, cidr="10.5.0.0/16", team_id=t.id)
    _, d = _last(db, Actions.SCOPE_ADDED)
    assert "raw" not in d["after"]


def test_bootstrap_active_user_logs_role_changed_and_forces_change(db, settings, make_user):
    u = make_user("Lecteur", email="root@example.com")
    settings.bootstrap_admin_email = "root@example.com"
    settings.bootstrap_admin_password = "UnMotDePasseSolide123"
    svc.bootstrap_admin(db, settings)
    assert u.must_change_password is True
    assert security.verify_password(u.password_hash, "UnMotDePasseSolide123")
    _last(db, Actions.USER_ROLE_CHANGED)
    assert db.query(AuditLog).filter_by(action=Actions.USER_REACTIVATED).count() == 0


# ---------------------------------------------------------------- fix round 2

def test_user_manage_reviewer_cannot_touch_admin(db, admin, make_user):
    svc.create_role(db, admin, "GestUsers", ["entry.read", "user.manage"])
    mgr = make_user("GestUsers")
    with pytest.raises(PermissionError):
        svc.review_user(db, mgr, admin, keep=False)
    with pytest.raises(PermissionError):
        svc.review_user(db, mgr, admin, keep=True)
    assert admin.state == "active"
    low = make_user("Lecteur")
    svc.review_user(db, mgr, low, keep=True)  # plus bas : autorisé


def test_update_role_cannot_strip_more_privileged_role(db, admin, make_user):
    big = svc.create_role(db, admin, "Gros", list(policy.PERMISSIONS))
    svc.create_role(db, admin, "GestRoles", ["entry.read", "role.manage"])
    holder = make_user("GestRoles")
    with pytest.raises(PermissionError):
        svc.update_role(db, holder, big, perms=["entry.read"])
    assert len(policy._role_permissions(db, big.id)) == len(policy.PERMISSIONS)


def test_team_manage_member_cannot_widen_own_team(db, admin, make_user, make_team):
    svc.create_role(db, admin, "GestEquipes", ["entry.read", "team.manage"])
    holder = make_user("GestEquipes")
    own = make_team(ttl_max_days=5)
    other = make_team(ttl_max_days=5)
    svc.add_member(db, admin, own, holder)
    with pytest.raises(PermissionError):
        svc.update_team(db, holder, own, can_permanent=True)
    with pytest.raises(PermissionError):
        svc.update_team(db, holder, own, ttl_max_days=30)
    svc.update_team(db, holder, own, ttl_max_days=2)  # restreindre reste permis
    svc.update_team(db, holder, other, can_permanent=True)
    svc.update_team(db, admin, own, can_permanent=True)


def test_service_refuses_pending_caller_work(db, admin, make_user):
    u = make_user()
    u.name = "modifié par l'appelant"
    with pytest.raises(RuntimeError, match="travail en attente"):
        svc.update_user(db, admin, u, name="x")
    db.rollback()


def test_holds_all_permissions_follows_admin_role_in_db(db, admin, make_user):
    svc.create_role(db, admin, "Presque", [p for p in policy.PERMISSIONS if p != "system.status"])
    u = make_user("Presque")
    assert not policy.holds_all_permissions(u)
    db.query(RolePermission).filter_by(role_id=_role(db, "Admin").id,
                                       permission="system.status").delete()
    db.commit()
    assert policy.holds_all_permissions(u)


def test_users_review_due_returns_snapshots(db, make_user, make_team):
    t = make_team()
    resp = make_user("Responsable", teams=[t])
    member = make_user("Contributeur", teams=[t], next_review_at=utcnow() - timedelta(days=1))
    expected = svc.UserReviewDue(member.id, member.email, member.name, (resp.email,))
    out = svc.users_review_due(db)
    assert not db.in_transaction()
    assert out == [expected]


def test_job_logs_only_last_admin_as_skip(db, settings, make_user, caplog):
    a = make_user("Admin", created_at=utcnow() - timedelta(days=500))
    with caplog.at_level(logging.INFO, logger="app.users"):
        assert svc.suspend_inactive(db, settings) == 0
    assert "dernier administrateur" in caplog.text and a.state == "active"
    assert issubclass(svc.LastAdminError, ValueError)


def test_team_ttl_none_to_number_cannot_raise_member_limit(db, admin, make_user, make_team):
    svc.create_role(db, admin, "GestEquipes", ["entry.read", "team.manage"])
    holder = make_user("GestEquipes", ttl_max_days=7)
    own = make_team()
    svc.add_member(db, admin, own, holder)
    with pytest.raises(PermissionError):
        svc.update_team(db, holder, own, ttl_max_days=3650)
    svc.update_team(db, holder, own, ttl_max_days=3)  # ne dépasse pas la limite actuelle (7)
    assert own.ttl_max_days == 3


def test_create_user_with_teams_requires_team_manage(db, make_user, make_team):
    make_user()
    db.add(Role(name="Comptes seuls", locked=False))
    db.flush()
    rid = db.query(Role.id).filter_by(name="Comptes seuls").scalar()
    db.add(RolePermission(role_id=rid, permission="user.manage"))
    db.commit()
    actor = make_user(role="Comptes seuls")
    team = make_team()
    lecteur = db.query(Role.id).filter_by(name="Lecteur").scalar()
    db.commit()
    with pytest.raises(PermissionError):
        svc.create_user(db, actor, email="t@example.com", name="t", role_id=lecteur,
                        team_ids=[team.id])
    assert db.query(User).filter_by(email="t@example.com").first() is None
    assert db.query(TeamMember).filter_by(team_id=team.id).first() is None
    db.commit()


# ---------------------------------------------------------------- revue finale

def test_bootstrap_strong_password_no_forced_change(db, settings):
    settings.bootstrap_admin_email = "root@example.com"
    settings.bootstrap_admin_password = "UnMotDePasseSolide123"
    admin = svc.bootstrap_admin(db, settings)
    assert admin.must_change_password is False


def test_create_user_queues_account_mail_in_same_transaction(db, settings, admin):
    from app.models import MailOutbox
    role = _role(db, "Lecteur")
    pair = security.temp_password_with_hash()
    u, temp = svc.create_user(db, admin, email="new@example.com", name="Nouvel",
                              role_id=role.id, temp=pair)
    assert temp == pair[0] and u.password_hash == pair[1]
    mails = db.query(MailOutbox).filter_by(to_addr="new@example.com").all()
    assert len(mails) == 1 and temp not in mails[0].body
    # création refusée : ni compte ni mail
    with pytest.raises(ValueError):
        svc.create_user(db, admin, email="new@example.com", name="x", role_id=role.id)
    assert db.query(MailOutbox).filter_by(to_addr="new@example.com").count() == 1


def test_admin_reset_password_accepts_precomputed_hash(db, admin, make_user):
    u = make_user()
    pair = security.temp_password_with_hash()
    assert svc.admin_reset_password(db, admin, u, temp=pair) == pair[0]
    assert u.password_hash == pair[1] and u.must_change_password is True


@pytest.fixture
def team_manager(db, admin, make_user):
    svc.create_role(db, admin, "GestEquipes", ["entry.read", "team.manage"])
    return make_user("GestEquipes")


def test_team_manage_cannot_touch_grants_of_more_privileged(db, admin, team_manager,
                                                            make_user, make_team):
    team = make_team()
    boss = make_user("Admin", teams=[team])
    s = svc.add_scope(db, admin, cidr="10.9.0.0/16", user_id=boss.id)
    with pytest.raises(policy.AccessDenied):
        svc.remove_member(db, team_manager, team, boss)
    with pytest.raises(policy.AccessDenied):
        svc.add_member(db, team_manager, make_team(), boss)
    with pytest.raises(policy.AccessDenied):
        svc.add_scope(db, team_manager, cidr="10.8.0.0/16", user_id=boss.id)
    with pytest.raises(policy.AccessDenied):
        svc.remove_scope(db, team_manager, s)
    assert policy.team_ids_of(boss) == [team.id]
    assert db.query(Scope).filter_by(user_id=boss.id).count() == 1
    # compte moins privilégié : permis
    reader = make_user("Lecteur")
    svc.add_member(db, team_manager, team, reader)
    rs = svc.add_scope(db, team_manager, cidr="10.7.0.0/16", user_id=reader.id)
    svc.remove_scope(db, team_manager, rs)
    svc.remove_member(db, team_manager, team, reader)
    # équipe : non concerné ; un admin garde l'auto-attribution
    svc.add_scope(db, team_manager, cidr="10.6.0.0/16", team_id=team.id)
    svc.add_member(db, admin, make_team(), admin)
    svc.add_scope(db, admin, cidr="10.5.0.0/16", user_id=admin.id)


def test_bootstrap_hashes_outside_transaction(db, settings, monkeypatch):
    from tests.test_web_auth import _probe
    res = _probe(monkeypatch, settings, [(security, "hash_password")])
    settings.bootstrap_admin_email = "root@example.com"
    settings.bootstrap_admin_password = "UnMotDePasseSolide123"
    db.query(User).count()  # transaction de lecture ouverte par l'appelant
    assert svc.bootstrap_admin(db, settings) is not None
    assert res == [True]
