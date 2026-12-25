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
    try:
        return db.query(model).filter(*where).count()
    finally:
        db.rollback()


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


def test_user_review_open_then_relance_then_nothing(db, make_user, settings, monkeypatch):
    admin = make_user(role="Admin")
    u = make_user(next_review_at=utcnow() - timedelta(days=1))
    jobs.run_hourly()
    jobs.run_hourly()
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower()) == 1
    # la relance part à mi-délai de grâce (7 j par défaut)
    monkeypatch.setattr(jobs, "utcnow", lambda: utcnow() + timedelta(days=7))
    jobs.run_hourly()
    jobs.run_hourly()
    rows = db.query(MailOutbox).filter(MailOutbox.to_addr == admin.email.lower()).all()
    assert len(rows) == 2 and "Rappel :" in rows[1].subject
    db.rollback()
    assert _count(db, AuditLog, AuditLog.action == "user.review_due") == 2
    jobs.run_hourly()
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower()) == 2
    # nouveau cycle : on notifie de nouveau
    monkeypatch.undo()
    u.next_review_at = utcnow() - timedelta(hours=1)
    db.commit()
    jobs.run_hourly()
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower()) == 3


def test_no_recipient_keeps_flag_unset(db, make_user, caplog):
    u = make_user(state="suspended")
    e = _entry(db, u, expires_at=utcnow() + timedelta(days=1))
    p = _entry(db, u, value="10.0.0.2", kind="perm", next_review_at=utcnow() - timedelta(days=30))
    caplog.set_level("WARNING")
    jobs.run_hourly()
    db.refresh(e)
    db.refresh(p)
    assert e.expiry_notified_at is None and p.review_notified_at is None and not p.escalated
    assert _count(db, MailOutbox) == 0
    assert _count(db, AuditLog, AuditLog.action.in_(
        ["entry.expiry_notice", "entry.review_due", "entry.escalated"])) == 0
    assert "destinataire" in caplog.text
    make_user(role="Admin")
    jobs.run_hourly()
    db.refresh(e)
    assert e.expiry_notified_at is not None


def test_user_review_no_recipient_retries(db, make_user):
    make_user(next_review_at=utcnow() - timedelta(days=1))
    jobs.run_hourly()
    assert _count(db, AuditLog, AuditLog.action == "user.review_due") == 0
    assert _count(db, AppState, AppState.key.like("user_review_notified:%")) == 0


def test_job_exception_is_logged_not_raised(db, monkeypatch, caplog):
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(jobs.entries, "due_expiry_notices", boom)
    monkeypatch.setattr(jobs.mailer, "send_pending", boom)
    monkeypatch.setattr(jobs.backup, "run", boom)
    monkeypatch.setattr(jobs.entries, "expire_due", boom)
    for job in (jobs.run_hourly, jobs.run_mail, jobs.run_daily_backup, jobs.run_every_5min):
        assert job() is None
    assert "boom" in caplog.text
    assert any(r.exc_info and r.levelname == "ERROR" for r in caplog.records)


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


def test_backup_without_db_file_does_nothing(settings, db, monkeypatch):
    from app import db as dbmod
    import sqlalchemy
    monkeypatch.setattr(dbmod, "engine", sqlalchemy.create_engine("sqlite://"))
    assert backup.run(settings) is None
    monkeypatch.setattr(dbmod, "engine",
                        sqlalchemy.create_engine(f"sqlite:///{settings.data_dir / 'nope.db'}"))
    assert backup.run(settings) is None
    assert not list((settings.data_dir / "backups").glob("*")) \
        if (settings.data_dir / "backups").exists() else True
    assert not (settings.data_dir / "nope.db").exists()


def test_scheduler_times_and_next_runs(settings):
    s = jobs.build_scheduler(settings)
    s.start(paused=True)
    try:
        runs = jobs.next_runs(s)
        assert set(runs) == {"every_5min", "hourly", "mail", "backup", "digest"}
        assert runs["backup"].hour == 1 and runs["backup"].minute == 30
        assert all(j.misfire_grace_time == 3600 for j in s.get_jobs())
    finally:
        s.shutdown(wait=False)
    assert jobs.next_runs(None) == {}


def test_app_state_scheduler(settings, db):
    app = create_app(settings)
    with TestClient(app):
        assert app.state.scheduler is None
    on = settings.model_copy(update={"scheduler_enabled": True})
    app = create_app(on)
    with TestClient(app):
        assert app.state.scheduler is not None and app.state.scheduler.running


def test_policy_is_active_public():
    from app import policy
    assert policy.is_active is policy._is_active


def test_blocked_file_queues_alert(db, make_user, settings):
    make_user(role="Admin")
    (settings.wl_output_dir / settings.wl_output_filename).write_text("9.9.9.9\n8.8.8.8\n")
    jobs.run_reconcile()
    assert _count(db, MailOutbox, MailOutbox.subject.like("%bloquée%")) == 1


def test_missing_output_dir_queues_failure_alert(db, make_user, settings):
    make_user(role="Admin")
    settings.wl_output_dir.rmdir()
    jobs.run_reconcile()
    assert _count(db, MailOutbox, MailOutbox.subject.like("%ALERTE%")) >= 1
    assert _count(db, AuditLog, AuditLog.action == "file.write_failed") == 1


def test_run_mail_without_smtp_sets_error(db):
    jobs.run_mail()
    row = db.get(AppState, "mail.last_error")
    assert row is not None and "SMTP" in row.value
    db.rollback()


def test_daily_digest_queues_mail(db, make_user):
    admin = make_user(role="Admin")
    u = make_user()
    _entry(db, u)
    with jobs.session_scope() as s:
        jobs.log_event(s, actor=None, action="entry.added", target="10.0.0.1")
    jobs.run_daily_digest()
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower()) == 1


def test_hourly_suspends_expired_account(db, make_user):
    make_user(role="Admin")
    u = make_user(valid_until=utcnow() - timedelta(hours=1))
    jobs.run_hourly()
    db.refresh(u)
    assert u.state == "suspended"


def test_escalation_goes_to_team_peers_and_admins_not_author(db, make_user, make_team):
    t = make_team()
    author = make_user("Responsable", teams=[t])
    peer = make_user("Responsable", teams=[t])
    admin = make_user(role="Admin")
    _entry(db, author, value="10.0.0.9", kind="perm", team_id=t.id,
           next_review_at=utcnow() - timedelta(days=30))
    jobs.run_hourly()
    esc = MailOutbox.subject.like("%escalad%")
    assert _count(db, MailOutbox, MailOutbox.to_addr == peer.email.lower(), esc) == 1
    assert _count(db, MailOutbox, MailOutbox.to_addr == admin.email.lower(), esc) == 1
    assert _count(db, MailOutbox, MailOutbox.to_addr == author.email.lower(), esc) == 0
