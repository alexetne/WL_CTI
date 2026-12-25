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
