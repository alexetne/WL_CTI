from datetime import timedelta

from fastapi.testclient import TestClient

from app import backup, jobs
from app.main import create_app
from app.models import AppState, AuditLog, Entry, MailOutbox
from app.timeutil import utcnow


def _entry(db, user, value="10.0.0.1", **kw):
    kw.setdefault("kind", "temp")
    e = Entry(value=value, ip_version=4, author_id=user.id, reason="t", **kw)
    db.add(e)
    db.commit()
    return e


def _count(db, model, *where):
    db.rollback()
    return db.query(model).filter(*where).count()


def test_hourly_job_notifies_once(db, make_user):
    u = make_user()
    e = _entry(db, u, expires_at=utcnow() + timedelta(days=1))
    jobs.run_hourly()
    jobs.run_hourly()
    assert _count(db, MailOutbox, MailOutbox.to_addr == u.email.lower()) == 1
    assert _count(db, AuditLog, AuditLog.action == "entry.expiry_notice") == 1
    db.refresh(e)
    assert e.expiry_notified_at is not None


def test_hourly_review_and_escalation_once(db, make_user):
    admin = make_user(role="Admin")
    u = make_user()
    e = _entry(db, u, kind="perm", next_review_at=utcnow() - timedelta(days=30))
    for _ in range(2):
        jobs.run_hourly()
    db.refresh(e)
    assert e.review_notified_at is not None and e.escalated
    assert _count(db, AuditLog, AuditLog.action == "entry.review_due") == 1
    assert _count(db, AuditLog, AuditLog.action == "entry.escalated") == 1
    assert _count(db, MailOutbox, MailOutbox.to_addr == u.email.lower()) == 1
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower(),
                  MailOutbox.subject.like("%escalad%")) == 1


def test_user_review_notified_once_per_cycle(db, make_user):
    admin = make_user(role="Admin")
    u = make_user(next_review_at=utcnow() - timedelta(days=1))
    jobs.run_hourly()
    jobs.run_hourly()
    assert _count(db, AuditLog, AuditLog.action == "user.review_due") == 1
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower()) == 1
    u.next_review_at = utcnow() - timedelta(hours=1)
    db.commit()
    jobs.run_hourly()
    assert _count(db, AuditLog, AuditLog.action == "user.review_due") == 2


def test_job_exception_is_logged_not_raised(db, monkeypatch, caplog):
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(jobs.entries, "due_expiry_notices", boom)
    monkeypatch.setattr(jobs.mailer, "send_pending", boom)
    monkeypatch.setattr(jobs.backup, "run", boom)
    monkeypatch.setattr(jobs.entries, "expire_due", boom)
    jobs.run_hourly()
    jobs.run_mail()
    jobs.run_daily_backup()
    jobs.run_every_5min()
    assert "boom" in caplog.text


def test_backup_keeps_30(db, settings):
    d = settings.data_dir / "backups"
    d.mkdir()
    for i in range(1, 36):
        (d / f"wl-2020{(i - 1) // 28 + 1:02d}{(i - 1) % 28 + 1:02d}.db").write_bytes(b"x")
    path = backup.run(settings)
    files = sorted(d.glob("wl-*.db"))
    assert len(files) == 30 and path in files
    import sqlite3
    assert sqlite3.connect(path).execute("select count(*) from app_state").fetchone()
    assert _count(db, AuditLog, AuditLog.action == "system.backup") == 1


def test_startup_reconciles_and_logs_started(settings, db):
    app = create_app(settings)
    with TestClient(app) as c:
        assert c.get("/healthz").status_code == 200
    assert (settings.wl_output_dir / settings.wl_output_filename).exists()
    assert _count(db, AuditLog, AuditLog.action == "system.started") == 1


def test_startup_survives_missing_output_dir(settings, db):
    settings.wl_output_dir.rmdir()
    settings_missing = settings.model_copy(update={"wl_output_dir": settings.wl_output_dir / "x" / "y"})
    with TestClient(create_app(settings_missing)) as c:
        assert c.get("/healthz").status_code == 200


def test_build_scheduler(settings):
    s = jobs.build_scheduler(settings)
    assert {j.id for j in s.get_jobs()} == {"every_5min", "hourly", "mail", "backup", "digest"}
    assert all(j.max_instances == 1 and j.coalesce for j in s.get_jobs())
