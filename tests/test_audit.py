import json

from app.audit import Actions, log_event
from app.models import AuditLog


def _lines(settings):
    p = settings.log_dir / "audit.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


def test_log_event_persisted_and_jsonl(db, settings, make_user):
    u = make_user()
    log_event(db, actor=u, action=Actions.ENTRY_ADDED, target="10.0.0.1",
              details={"note": "é"}, ip="1.2.3.4")
    db.commit()
    row = db.query(AuditLog).one()
    assert row.actor_label == u.email and row.actor_id == u.id
    (line,) = _lines(settings)
    assert set(line) == {"ts", "actor", "action", "target", "details", "ip"}
    assert line["ts"].endswith("Z")
    assert line["actor"] == u.email and line["action"] == "entry.added"
    assert line["details"] == {"note": "é"} and line["ip"] == "1.2.3.4"


def test_rollback_writes_nothing(db, settings):
    log_event(db, actor=None, action=Actions.SYSTEM_STARTED)
    db.rollback()
    assert db.query(AuditLog).count() == 0
    assert _lines(settings) == []
    db.commit()
    assert _lines(settings) == []


def test_system_actor_label(db):
    row = log_event(db, actor=None, action=Actions.SYSTEM_STARTED)
    db.commit()
    assert row.actor_label == "système" and row.actor_id is None


def test_savepoint_rollback_keeps_earlier_lines(db, settings):
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="before")
    sp = db.begin_nested()
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="in")
    sp.rollback()
    db.commit()
    assert [r.target for r in db.query(AuditLog).all()] == ["before"]
    assert [l["target"] for l in _lines(settings)] == ["before"]


def test_close_without_commit_clears_pending(db, settings):
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="x")
    db.close()
    db.commit()
    assert _lines(settings) == []
    assert "audit_pending" not in db.info


def test_unwritable_log_dir_does_not_raise(db, settings, caplog):
    settings.log_dir.rmdir() if not any(settings.log_dir.iterdir()) else None
    settings.log_dir.write_text("pas un dossier")  # mkdir/open lèvent OSError
    log_event(db, actor=None, action=Actions.SYSTEM_STARTED)
    with caplog.at_level("ERROR", logger="app.audit"):
        db.commit()
    assert db.query(AuditLog).count() == 1
    assert any(r.name == "app.audit" for r in caplog.records)


def test_released_savepoint_then_outer_rollback_writes_nothing(db, settings):
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="a")
    sp = db.begin_nested()
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="b")
    sp.commit()
    db.rollback()
    assert db.query(AuditLog).count() == 0
    assert _lines(settings) == []

    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="x")
    with db.begin_nested():
        log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="y")
    db.rollback()
    assert db.query(AuditLog).count() == 0
    assert _lines(settings) == []


def test_released_savepoint_then_outer_commit_writes_once(db, settings):
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="a")
    with db.begin_nested():
        log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="b")
    log_event(db, actor=None, action=Actions.ENTRY_ADDED, target="c")
    db.commit()
    assert [l["target"] for l in _lines(settings)] == ["a", "b", "c"]
    assert db.query(AuditLog).count() == 3
