from datetime import date, datetime, timedelta

import pytest

from app.audit import Actions
from app.models import AuditLog, Entry, Role, RolePermission
from app.services import entries as svc
from app.timeutil import to_local, utcnow


def _file(settings):
    return (settings.wl_output_dir / settings.wl_output_filename)


def _count(db, action):
    return db.query(AuditLog).filter_by(action=action).count()


@pytest.fixture
def setup(db, make_user, make_team):
    team = make_team(scopes=["10.10.0.0/16"], can_permanent=True)
    user = make_user(role="Responsable", teams=[team])
    return team, user


def _add(db, user, text, **kw):
    kw.setdefault("kind", "temp")
    kw.setdefault("ttl_days", 7)
    kw.setdefault("until", None)
    kw.setdefault("team_id", None)
    kw.setdefault("reason", "test")
    kw.setdefault("ip", "127.0.0.1")
    return svc.add_entries(db, user, text, **kw)


def _active(db, value, **kw):
    return db.query(Entry).filter_by(value=value, status="active").one()


def test_add_mixed_batch(db, settings, setup, make_user):
    team, user = setup
    other = make_user(role="Contributeur", teams=[team], email="other@example.com")
    _add(db, other, "10.10.1.1")
    res = _add(db, user, "10.10.2.0/24\n10.10.1.1\nnope\n192.168.0.1")
    assert [r.status for r in res] == ["added", "duplicate", "invalid", "denied"]
    assert db.query(Entry).filter_by(status="active").count() == 2
    assert _count(db, Actions.ENTRY_ADDED) == 2  # 1 par ajout
    assert (_count(db, Actions.ENTRY_DUPLICATE), _count(db, Actions.ENTRY_INVALID),
            _count(db, Actions.ENTRY_DENIED)) == (1, 1, 1)
    assert _file(settings).read_text() == "10.10.1.1\n10.10.2.0/24\n"
    assert res[3].message and "périmètre" in res[3].message


def test_warnings_do_not_block(db, setup, make_user, make_team):
    t = make_team(scopes=["10.0.0.0/8"], can_permanent=True)
    u = make_user(role="Contributeur", teams=[t])
    res = _add(db, u, "10.0.0.0/8")
    assert res[0].status == "added"
    assert "BROAD" in [w.code for w in res[0].warnings]
    assert _active(db, "10.0.0.0/8")


def test_duplicate_message_names_author(db, setup, make_user):
    team, user = setup
    other = make_user(role="Contributeur", teams=[team], email="auteur@example.com")
    _add(db, other, "10.10.1.1")
    res = _add(db, user, "10.10.1.1")
    assert res[0].status == "duplicate"
    assert "auteur@example.com" in res[0].message
    assert to_local(utcnow()).strftime("%d/%m/%Y") in res[0].message
    assert res[0].existing is not None


def test_concurrent_duplicate_is_reported_not_duplicated(db, setup, make_user, monkeypatch):
    team, user = setup
    other = make_user(role="Contributeur", teams=[team], email="x@example.com")
    _add(db, other, "10.10.1.1")
    monkeypatch.setattr(svc, "_active_index", lambda db: {})  # la course : liste périmée
    res = _add(db, user, "10.10.1.1\n10.10.3.3")
    assert [r.status for r in res] == ["duplicate", "added"]
    assert db.query(Entry).filter_by(value="10.10.1.1", status="active").count() == 1
    assert _count(db, Actions.ENTRY_DUPLICATE) == 1


def test_custom_date_is_end_of_day_paris(db, setup, monkeypatch):
    _, user = setup
    monkeypatch.setattr(svc, "utcnow", lambda: datetime(2027, 3, 1, 12, 0))
    _add(db, user, "10.10.1.1", until=date(2027, 3, 28), ttl_days=None)
    e = _active(db, "10.10.1.1")
    assert e.expires_at == datetime(2027, 3, 28, 21, 59, 59)
    assert e.ttl_days == 27  # jours calendaires


def test_until_in_past_denied(db, setup):
    _, user = setup
    res = _add(db, user, "10.10.1.1\n10.10.1.2", until=date(2020, 1, 1), ttl_days=None)
    assert [r.status for r in res] == ["denied", "denied"]
    assert db.query(Entry).count() == 0


def test_reason_required(db, settings, setup):
    _, user = setup
    with pytest.raises(ValueError, match="Justification obligatoire"):
        _add(db, user, "10.10.1.1", reason="   ")
    assert db.query(Entry).count() == 0 and db.query(AuditLog).count() == 0


def test_perm_has_review_date(db, settings, setup):
    _, user = setup
    _add(db, user, "10.10.1.1", kind="perm", ttl_days=None)
    e = _active(db, "10.10.1.1")
    assert e.ttl_days is None and e.expires_at is None
    assert abs(e.next_review_at - (utcnow() + timedelta(days=settings.review_interval_days))) < timedelta(minutes=1)


def test_team_default_and_foreign_team(db, setup, make_team, make_user):
    team, user = setup
    _add(db, user, "10.10.1.1")
    assert _active(db, "10.10.1.1").team_id == team.id
    t2 = make_team(scopes=["10.10.0.0/16"])
    res = _add(db, user, "10.10.1.2", team_id=t2.id)
    assert res[0].status == "denied"
    loner = make_user(role="Contributeur")
    assert _add(db, loner, "10.10.1.3")[0].status == "denied"
    admin = make_user(role="Admin")
    assert _add(db, admin, "10.10.1.4", team_id=t2.id, kind="temp")[0].status == "denied"  # hors périmètre


def test_preview_writes_nothing(db, setup):
    _, user = setup
    res = svc.preview(db, user, "10.10.1.1\nbad", kind="temp", ttl_days=7)
    assert [r.status for r in res] == ["added", "invalid"]
    assert db.query(Entry).count() == 0 and db.query(AuditLog).count() == 0


def test_extend_uses_original_duration(db, setup):
    _, user = setup
    _add(db, user, "10.10.1.1", ttl_days=30)
    e = _active(db, "10.10.1.1")
    e.expires_at = utcnow() + timedelta(days=1)
    e.expiry_notified_at = utcnow()
    db.commit()
    svc.extend(db, user, e, ip=None)
    assert abs(e.expires_at - (utcnow() + timedelta(days=30))) < timedelta(minutes=1)
    assert e.expiry_notified_at is None
    assert _count(db, Actions.ENTRY_EXTENDED) == 1


def test_extend_rules(db, setup, make_user, make_team):
    team, user = setup
    _add(db, user, "10.10.1.1")
    _add(db, user, "10.10.1.2", kind="perm", ttl_days=None)
    with pytest.raises(ValueError):
        svc.extend(db, user, _active(db, "10.10.1.2"), ip=None)
    stranger = make_user(role="Contributeur", teams=[make_team(scopes=["10.10.0.0/16"])])
    with pytest.raises(PermissionError):
        svc.extend(db, stranger, _active(db, "10.10.1.1"), ip=None)


def test_extend_denied_for_other_team(db, setup, make_user, make_team):
    team, user = setup
    _add(db, user, "10.10.1.1")
    other_team = make_team(scopes=["10.10.0.0/16"])
    mgr = make_user(role="Responsable", teams=[other_team])
    with pytest.raises(PermissionError):
        svc.extend(db, mgr, _active(db, "10.10.1.1"), ttl_days=3, ip=None)


def test_remove_and_review(db, settings, setup, make_user):
    team, user = setup
    _add(db, user, "10.10.1.1", kind="perm", ttl_days=None)
    e = _active(db, "10.10.1.1")
    e.escalated = True
    e.review_notified_at = utcnow()
    db.commit()
    reviewer = make_user(role="Responsable", teams=[team])
    svc.confirm_review(db, reviewer, e, ip=None)
    assert e.escalated is False and e.review_notified_at is None
    with pytest.raises(ValueError):
        svc.remove(db, user, e, "  ", ip=None)
    svc.remove(db, user, e, "plus utile", ip=None)
    assert e.status == "removed" and _file(settings).read_text() == ""
    assert _count(db, Actions.ENTRY_REMOVED) == 1


def test_expire_due_removes_from_file(db, settings, setup):
    _, user = setup
    _add(db, user, "10.10.1.1\n10.10.1.2")
    e = _active(db, "10.10.1.1")
    e.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    assert svc.expire_due(db, settings) == 1
    assert e.status == "expired"
    assert _file(settings).read_text() == "10.10.1.2\n"
    assert _count(db, Actions.ENTRY_EXPIRED) == 1
    assert svc.expire_due(db, settings) == 0


def test_escalation_after_grace_not_removed(db, settings, setup):
    _, user = setup
    _add(db, user, "10.10.1.1", kind="perm", ttl_days=None)
    e = _active(db, "10.10.1.1")
    e.next_review_at = utcnow() - timedelta(days=1)
    db.commit()
    assert svc.due_reviews(db) == [e] and svc.due_escalations(db, settings) == []
    e.next_review_at = utcnow() - timedelta(days=settings.review_grace_days + 1)
    db.commit()
    assert svc.due_escalations(db, settings) == [e]
    assert e.status == "active" and "10.10.1.1" in _file(settings).read_text()


def test_due_expiry_notices(db, settings, setup):
    _, user = setup
    _add(db, user, "10.10.1.1", ttl_days=2)
    _add(db, user, "10.10.1.2", ttl_days=30)
    assert [e.value for e in svc.due_expiry_notices(db, settings)] == ["10.10.1.1"]


def test_todo_for(db, settings, setup, make_user, make_team):
    team, user = setup
    _add(db, user, "10.10.1.1", ttl_days=1)
    _add(db, user, "10.10.1.2", kind="perm", ttl_days=None)
    p = _active(db, "10.10.1.2")
    p.next_review_at = utcnow() - timedelta(days=30)
    db.commit()
    assert svc.todo_for(db, user)["count"] == 2
    p.escalated = True
    db.commit()
    todo = svc.todo_for(db, user)
    # l'auteur garde sa revue due ; l'escalade va aux autres Responsables et aux admins
    assert todo["escalations"] == [] and todo["count"] == 2
    peer = make_user(role="Responsable", teams=[team])
    assert [e.value for e in svc.todo_for(db, peer)["escalations"]] == ["10.10.1.2"]
    admin = make_user(role="Admin")
    assert [e.value for e in svc.todo_for(db, admin)["escalations"]] == ["10.10.1.2"]
    stranger = make_user(role="Contributeur", teams=[make_team()])
    assert svc.todo_for(db, stranger)["count"] == 0


def test_failed_audit_rolls_back_first_entry(db, setup, monkeypatch):
    _, user = setup
    real = svc.log_event

    def boom(db_, **kw):
        if kw["action"] == Actions.ENTRY_INVALID:
            raise RuntimeError("audit KO")
        return real(db_, **kw)

    monkeypatch.setattr(svc, "log_event", boom)
    with pytest.raises(RuntimeError):
        _add(db, user, "10.10.3.3\nnope")
    db.rollback()
    assert db.query(Entry).count() == 0 and db.query(AuditLog).count() == 0


def test_rolled_back_savepoint_keeps_other_lines(db, setup, make_user, monkeypatch):
    team, user = setup
    other = make_user(role="Contributeur", teams=[team], email="o@example.com")
    _add(db, other, "10.10.1.2")
    monkeypatch.setattr(svc, "_active_index", lambda db: {})
    res = _add(db, user, "10.10.1.1\n10.10.1.2\n10.10.1.3")
    assert [r.status for r in res] == ["added", "duplicate", "added"]
    assert {e.value for e in db.query(Entry).filter_by(status="active")} == {
        "10.10.1.1", "10.10.1.2", "10.10.1.3"}


def test_non_unique_integrity_error_is_not_hidden(db, setup, monkeypatch):
    _, user = setup
    real = svc.Entry

    class Proxy:
        def __call__(self, **kw):
            return real(**{**kw, "author_id": 99999})

        def __getattr__(self, name):
            return getattr(real, name)

    monkeypatch.setattr(svc, "Entry", Proxy())
    monkeypatch.setattr(svc, "_active_entry", lambda db, v: None)
    from sqlalchemy.exc import IntegrityError
    with pytest.raises(IntegrityError):
        _add(db, user, "10.10.1.1")


def test_in_batch_duplicate_message(db, setup):
    _, user = setup
    res = _add(db, user, "10.10.1.1\n10.10.1.1")
    assert [r.status for r in res] == ["added", "duplicate"]
    assert "saisie" in res[1].message
    row = db.query(AuditLog).filter_by(action=Actions.ENTRY_DUPLICATE).one()
    assert '"in_batch": true' in row.details


def test_until_thirty_days_with_max_thirty_accepted(db, make_user, make_team):
    t = make_team(scopes=["10.10.0.0/16"], ttl_max_days=30)
    u = make_user(role="Contributeur", teams=[t])
    until = to_local(utcnow()).date() + timedelta(days=30)
    res = _add(db, u, "10.10.1.1", until=until, ttl_days=None)
    assert res[0].status == "added"
    assert _active(db, "10.10.1.1").ttl_days == 30


def test_can_use_team_requires_add_permission(db, make_user, make_team):
    t = make_team(scopes=["10.10.0.0/16"])
    reader = make_user(role="Lecteur", teams=[t])
    assert svc.policy.can_use_team(reader, t.id) is False


def test_extend_zero_ttl_denied(db, setup):
    _, user = setup
    _add(db, user, "10.10.1.1")
    with pytest.raises(PermissionError):
        svc.extend(db, user, _active(db, "10.10.1.1"), ttl_days=0, ip=None)


def test_confirm_review_with_review_entries_only(db, setup, make_user, make_team):
    team, user = setup
    _add(db, user, "10.10.1.1", kind="perm", ttl_days=None)
    e = _active(db, "10.10.1.1")
    role = Role(name="Relecteur")
    db.add(role)
    db.flush()
    db.add(RolePermission(role_id=role.id, permission="review.entries"))
    db.commit()
    rev = make_user(role="Relecteur", teams=[team])
    svc.confirm_review(db, rev, e, ip=None)
    stranger = make_user(role="Relecteur", teams=[make_team()])
    with pytest.raises(PermissionError):
        svc.confirm_review(db, stranger, e, ip=None)


def test_todo_manage_all_does_not_list_everything(db, setup, make_user, make_team):
    team, user = setup
    _add(db, user, "10.10.1.1", ttl_days=1)
    admin = make_user(role="Admin")
    assert svc.todo_for(db, admin)["expiring"] == []
    mate = make_user(role="Responsable", teams=[team])
    assert len(svc.todo_for(db, mate)["expiring"]) == 1
    plain = make_user(role="Contributeur", teams=[team])
    assert svc.todo_for(db, plain)["expiring"] == []


def test_stale_reader_can_write_after_other_commit(db, setup, make_user):
    from app import db as dbmod
    team, user = setup
    a = dbmod.SessionLocal()
    b = dbmod.SessionLocal()
    try:
        ua = a.get(type(user), user.id)
        a.commit()
        ub = b.get(type(user), user.id)
        b.commit()
        a.query(Entry).count()  # A lit (BEGIN IMMEDIATE : verrou d'écriture pris d'emblée)
        a.commit()  # session courte : A relâche avant que B n'écrive
        _add(b, ub, "10.10.1.1")  # B écrit et commit
        res = _add(a, ua, "10.10.1.2")
        assert res[0].status == "added"
    finally:
        a.close()
        b.close()
    assert db.query(Entry).filter_by(status="active").count() == 2


def test_concurrent_adds_from_two_threads(db, setup):
    import threading
    from app import db as dbmod
    team, user = setup
    errors = []

    def run(value):
        s = dbmod.SessionLocal()
        try:
            u = s.get(type(user), user.id)
            res = _add(s, u, value)
            assert res[0].status == "added"
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            s.close()

    threads = [threading.Thread(target=run, args=(v,)) for v in ("10.10.1.1", "10.10.1.2")]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
    assert db.query(Entry).filter_by(status="active").count() == 2


# --- aperçu et ajout hors verrou d'écriture ---------------------------------

def _paste(n, base="10.10"):
    return "\n".join(f"{base}.{i // 250}.{i % 250 + 1}" for i in range(n))


def test_plan_parses_outside_any_transaction(db, settings, setup, monkeypatch):
    from app import db as dbmod
    from app import netutil
    from app.models import AppState
    _, user = setup
    seen = []
    real = netutil.parse_batch

    def spy(*a, **kw):
        seen.append(db.in_transaction())
        other = dbmod.SessionLocal()  # une autre session écrit pendant l'analyse
        try:
            other.add(AppState(key=f"probe{len(seen)}", value="1"))
            other.commit()
        finally:
            other.close()
        return real(*a, **kw)

    monkeypatch.setattr(netutil, "parse_batch", spy)
    svc.preview(db, user, "10.10.1.1", kind="temp", ttl_days=7)
    _add(db, user, "10.10.1.2")
    assert seen == [False, False]
    assert not db.in_transaction()


def test_large_plan_is_fast_and_uses_few_queries(db, settings, setup):
    from sqlalchemy import event
    from app import db as dbmod
    _, user = setup
    _add(db, user, _paste(1000))  # 1 000 existantes
    statements = []

    def count(*_):
        statements.append(1)

    event.listen(dbmod.engine, "before_cursor_execute", count)
    try:
        import time
        t0 = time.perf_counter()
        res = svc.preview(db, user, _paste(2000) + "\n10.10.0.0/16", kind="temp", ttl_days=7)
        elapsed = time.perf_counter() - t0
    finally:
        event.remove(dbmod.engine, "before_cursor_execute", count)
    assert len(res) == 2001
    assert [r.status for r in res[:1000]] == ["duplicate"] * 1000
    assert {r.status for r in res[1000:]} == {"added"}
    covers = [w for w in res[-1].warnings if w.code == "COVERS"]
    assert len(covers) == 2000
    assert len(statements) <= 15  # nombre fixe de requêtes, pas une par ligne
    assert elapsed < 3


def test_too_many_lines_refused(db, setup):
    _, user = setup
    with pytest.raises(ValueError, match="Trop de lignes"):
        svc.preview(db, user, _paste(svc.MAX_LINES + 1), kind="temp", ttl_days=7)
    with pytest.raises(ValueError, match="Trop de lignes"):
        _add(db, user, _paste(svc.MAX_LINES + 1))
    assert db.query(Entry).count() == 0


# --- refus journalisés -------------------------------------------------------

def test_entry_action_refusals_are_audited(db, settings, setup, make_user, make_team):
    import json
    from app.policy import AccessDenied
    team, user = setup
    _add(db, user, "10.10.1.1")
    _add(db, user, "10.10.1.2", kind="perm", ttl_days=None)
    stranger = make_user(role="Responsable", teams=[make_team(scopes=["10.10.0.0/16"])])
    temp, perm = _active(db, "10.10.1.1"), _active(db, "10.10.1.2")
    with pytest.raises(AccessDenied):
        svc.extend(db, stranger, temp, ttl_days=3, ip="192.0.2.1")
    with pytest.raises(AccessDenied):
        svc.confirm_review(db, stranger, perm, ip="192.0.2.1")
    with pytest.raises(PermissionError):  # AccessDenied est une PermissionError
        svc.remove(db, stranger, temp, "x", ip="192.0.2.1")
    capped = make_user(role="Contributeur", teams=[make_team(scopes=["10.10.0.0/16"],
                                                             ttl_max_days=2)])
    mine = _add(db, capped, "10.10.1.3", ttl_days=1)[0]
    assert mine.status == "added"
    with pytest.raises(AccessDenied):
        svc.extend(db, capped, _active(db, "10.10.1.3"), ttl_days=30, ip=None)
    assert not db.in_transaction()
    rows = db.query(AuditLog).filter_by(action=Actions.ENTRY_DENIED).order_by(AuditLog.id).all()
    details = [json.loads(r.details) for r in rows]
    assert [d["op"] for d in details] == ["extend", "review", "remove", "extend"]
    assert all(d["reason"] for d in details)
    assert [r.target for r in rows] == ["10.10.1.1", "10.10.1.2", "10.10.1.1", "10.10.1.3"]
    assert rows[0].actor_id == stranger.id and rows[0].source_ip == "192.0.2.1"
    assert "maximum" in details[3]["reason"]
    assert _active(db, "10.10.1.1").status == "active"
