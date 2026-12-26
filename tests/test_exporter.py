import hashlib
import os
import time

import pytest

from app import exporter
from app.audit import Actions
from app.exporter import get_state, reconcile
from app.models import AuditLog, Entry


def _entry(db, user, value, status="active"):
    e = Entry(value=value, ip_version=6 if ":" in value else 4, author_id=user.id,
              reason="t", kind="perm", status=status)
    db.add(e)
    db.commit()
    return e


def _target(settings):
    return settings.wl_output_dir / settings.wl_output_filename


def _count(db, action):
    return db.query(AuditLog).filter_by(action=action).count()


def test_first_write_creates_file_with_exact_content(db, settings, make_user):
    u = make_user()
    _entry(db, u, "10.10.20.0/24")
    _entry(db, u, "10.23.23.2")
    r = reconcile(db, settings)
    assert r.status == "written" and r.lines == 2
    text = "10.10.20.0/24\n10.23.23.2\n"
    assert _target(settings).read_text() == text
    assert r.sha256 == hashlib.sha256(text.encode()).hexdigest()
    st = get_state(db)
    assert st["file.last_hash"] == r.sha256 and st["file.last_lines"] == 2
    assert st["file.last_written_at"] is not None and st["file.blocked"] is False
    assert st["mail.last_ok_at"] is None
    assert _count(db, Actions.FILE_WRITTEN) == 1
    assert not [p for p in settings.wl_output_dir.iterdir() if p != _target(settings)]
    assert _target(settings).stat().st_mode & 0o777 == 0o644


def test_unchanged_when_same_content_no_rewrite(db, settings, make_user):
    _entry(db, make_user(), "10.0.0.1")
    reconcile(db, settings)
    os.utime(_target(settings), (1000, 1000))
    r = reconcile(db, settings)
    assert r.status == "unchanged"
    assert _target(settings).stat().st_mtime == 1000
    assert _count(db, Actions.FILE_WRITTEN) == 1


def test_expiry_removal_is_not_blocked(db, settings, make_user):
    u = make_user()
    _entry(db, u, "10.0.0.1")
    e2 = _entry(db, u, "10.0.0.2")
    reconcile(db, settings)
    e2.status = "expired"
    db.commit()
    r = reconcile(db, settings)
    assert r.status == "written"
    assert _target(settings).read_text() == "10.0.0.1\n"


def test_guard_blocks_unknown_lines_on_empty_db(db, settings):
    _target(settings).write_text("1.2.3.4\n")
    r = reconcile(db, settings)
    assert r.status == "blocked"
    assert _target(settings).read_text() == "1.2.3.4\n"
    st = get_state(db)
    assert st["file.blocked"] is True and st["file.blocked_extra"] == ["1.2.3.4"]
    db.commit()  # la lecture de l'état ouvre une transaction
    reconcile(db, settings)
    assert _count(db, Actions.FILE_BLOCKED) == 1  # une seule fois par changement d'état


def test_force_overwrite_logs_and_writes(db, settings, make_user):
    u = make_user()
    _target(settings).write_text("1.2.3.4\n")
    _entry(db, u, "10.0.0.1")
    assert reconcile(db, settings).status == "blocked"
    r = reconcile(db, settings, force=True, actor=u)
    assert r.status == "written"
    assert _target(settings).read_text() == "10.0.0.1\n"
    assert _count(db, Actions.FILE_FORCE_OVERWRITE) == 1
    st = get_state(db)
    assert st["file.blocked"] is False and st["file.blocked_extra"] == []


def test_manual_removal_of_lines_is_repaired(db, settings, make_user):
    u = make_user()
    _entry(db, u, "10.0.0.1")
    _entry(db, u, "10.0.0.2")
    reconcile(db, settings)
    _target(settings).write_text("10.0.0.1\n")
    r = reconcile(db, settings)
    assert r.status == "written"
    assert _target(settings).read_text() == "10.0.0.1\n10.0.0.2\n"


def test_empty_list_is_legitimate(db, settings):
    r = reconcile(db, settings)
    assert r.status == "written" and r.lines == 0
    assert _target(settings).read_text() == ""
    assert reconcile(db, settings).status == "unchanged"


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignore les droits")
def test_write_failure_keeps_previous_and_records_error(db, settings, make_user):
    u = make_user()
    _entry(db, u, "10.0.0.1")
    reconcile(db, settings)
    _entry(db, u, "10.0.0.2")
    calls = []
    settings.wl_output_dir.chmod(0o500)
    try:
        r = reconcile(db, settings, on_failure=lambda d, s, e: calls.append(e))
        db.commit()
        r2 = reconcile(db, settings, on_failure=lambda d, s, e: calls.append(e))
    finally:
        settings.wl_output_dir.chmod(0o700)
    assert r.status == "failed" and r.error and r2.status == "failed"
    assert _target(settings).read_text() == "10.0.0.1\n"
    assert get_state(db)["file.last_error"]
    assert len(calls) == 2  # le mailer limite lui-même
    assert _count(db, Actions.FILE_WRITE_FAILED) == 1  # message identique : pas de doublon
    db.commit()
    assert reconcile(db, settings).status == "written"
    assert get_state(db)["file.last_error"] == ""


def test_missing_dir_is_failure_not_created(db, settings):
    settings.wl_output_dir.rmdir()
    r = reconcile(db, settings)
    assert r.status == "failed" and r.error
    assert not settings.wl_output_dir.exists()
    assert get_state(db)["file.last_error"] == r.error


def test_ipv6_excluded_when_disabled(db, settings, make_user):
    u = make_user()
    _entry(db, u, "10.0.0.1")
    _entry(db, u, "2001:db8::1")
    settings.wl_include_ipv6 = False
    reconcile(db, settings)
    assert _target(settings).read_text() == "10.0.0.1\n"


def test_write_atomic_cleans_temp_on_failure(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise OSError("boom")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        exporter.write_atomic(tmp_path / "f.txt", "x\n")
    assert list(tmp_path.iterdir()) == []


# ---- fix round 1 ----
def test_guard_blocks_human_added_line_after_app_write(db, settings, make_user):
    _entry(db, make_user(), "10.0.0.1")
    reconcile(db, settings)
    _target(settings).write_text("10.0.0.1\n9.9.9.9\n")
    r = reconcile(db, settings)
    assert r.status == "blocked"
    assert _target(settings).read_text() == "10.0.0.1\n9.9.9.9\n"
    assert get_state(db)["file.blocked_extra"] == ["9.9.9.9"]


def test_crlf_and_blank_line_not_blocked(db, settings, make_user):
    _entry(db, make_user(), "10.0.0.1")
    reconcile(db, settings)
    _target(settings).write_bytes(b"10.0.0.1\r\n\r\n")
    assert reconcile(db, settings).status == "written"
    assert _target(settings).read_text() == "10.0.0.1\n"


def test_target_is_directory_fails(db, settings):
    _target(settings).mkdir()
    r = reconcile(db, settings)
    assert r.status == "failed" and r.error


def test_read_error_fails(db, settings, monkeypatch):
    _target(settings).write_text("10.0.0.1\n")
    real = type(_target(settings)).read_bytes

    def bad(self):
        if self.name == settings.wl_output_filename:
            raise PermissionError("denied")
        return real(self)
    monkeypatch.setattr(type(_target(settings)), "read_bytes", bad)
    r = reconcile(db, settings)
    assert r.status == "failed" and "denied" in r.error
    assert _target(settings).read_text() == "10.0.0.1\n"


def test_blocked_logged_again_after_unblock_and_reblock(db, settings, make_user):
    u = make_user()
    _entry(db, u, "10.0.0.1")
    _target(settings).write_text("1.2.3.4\n")
    assert reconcile(db, settings).status == "blocked"
    assert reconcile(db, settings, force=True).status == "written"
    _target(settings).write_text("10.0.0.1\n5.5.5.5\n")
    assert reconcile(db, settings).status == "blocked"
    assert _count(db, Actions.FILE_BLOCKED) == 2


def test_symlink_target_preserved(db, settings, make_user):
    _entry(db, make_user(), "10.0.0.1")
    real_dir = settings.wl_output_dir / "prod"
    real_dir.mkdir()
    real = real_dir / "list.txt"
    real.write_text("")
    _target(settings).symlink_to(real)
    assert reconcile(db, settings).status == "written"
    assert _target(settings).is_symlink()
    assert real.read_text() == "10.0.0.1\n"
    real.write_text("10.0.0.1\n7.7.7.7\n")
    assert reconcile(db, settings).status == "blocked"  # le garde-fou lit le vrai fichier


def test_dir_fsync_failure_is_best_effort(db, settings, make_user, monkeypatch):
    import errno
    import stat
    u = make_user()
    real = os.fsync

    def fs(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "invalid")
        return real(fd)
    monkeypatch.setattr(exporter.os, "fsync", fs)
    e = _entry(db, u, "10.0.0.1")
    _entry(db, u, "10.0.0.2")
    r = reconcile(db, settings)
    assert r.status == "written"
    assert get_state(db)["file.last_hash"] == r.sha256
    e.status = "expired"
    db.commit()
    assert reconcile(db, settings).status == "written"


def test_on_failure_exception_does_not_propagate(db, settings):
    settings.wl_output_dir.rmdir()

    def boom(*a):
        raise RuntimeError("mail down")
    r = reconcile(db, settings, on_failure=boom)
    assert r.status == "failed"


def test_blocked_extra_deduplicated_and_capped(db, settings):
    lines = [f"10.{i // 250}.{i % 250}.1" for i in range(1100)]
    _target(settings).write_text("\n".join(lines + lines[:5]) + "\n")
    assert reconcile(db, settings).status == "blocked"
    st = get_state(db)
    assert len(st["file.blocked_extra"]) == 1000
    assert st["file.blocked_extra_count"] == 1100


def test_concurrent_reconcile_stays_consistent(db, settings, make_user):
    import threading
    from app import db as dbmod
    u = make_user()
    errors = []

    def run():
        s = dbmod.SessionLocal()
        try:
            for _ in range(10):
                r = reconcile(s, settings)
                if r.status in ("blocked", "failed"):
                    errors.append(r)
        finally:
            s.close()

    for i in range(15):
        _entry(db, u, f"10.0.0.{i + 1}")
        ts = [threading.Thread(target=run) for _ in range(3)]
        [t.start() for t in ts]
        [t.join() for t in ts]
    assert not errors
    reconcile(db, settings)
    data = _target(settings).read_bytes()
    assert hashlib.sha256(data).hexdigest() == get_state(db)["file.last_hash"]
    assert len(data.splitlines()) == 15


def test_reconcile_refuses_open_transaction(db, settings, make_user):
    u = make_user()
    db.add(Entry(value="10.9.9.9", ip_version=4, author_id=u.id, reason="t", kind="perm"))
    db.flush()
    with pytest.raises(RuntimeError, match="après commit"):
        reconcile(db, settings)
    db.rollback()


# ---- revue finale : hors transaction, erreurs fichier ----
def test_no_transaction_held_during_file_io(db, settings, make_user, monkeypatch):
    from app import db as dbmod
    from app.models import AppState
    _entry(db, make_user(), "10.0.0.1")
    seen = []
    real = exporter.write_atomic

    def spy(path, content):
        seen.append(db.in_transaction())
        other = dbmod.SessionLocal()  # une autre session peut écrire pendant l'écriture
        try:
            other.add(AppState(key="probe", value="1"))
            other.commit()
        finally:
            other.close()
        return real(path, content)

    monkeypatch.setattr(exporter, "write_atomic", spy)
    assert reconcile(db, settings).status == "written"
    assert seen == [False] and not db.in_transaction()
    assert get_state(db)["file.last_hash"] == hashlib.sha256(b"10.0.0.1\n").hexdigest()


def test_final_commit_retried_when_locked(db, settings, monkeypatch):
    from sqlalchemy.exc import OperationalError
    monkeypatch.setattr(exporter.time, "sleep", lambda s: None)
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise OperationalError("UPDATE", {}, Exception("database is locked"))
        exporter._set(db, "file.last_error", "x")
    assert exporter._commit_with_retry(db, flaky) is True
    assert len(calls) == 2 and get_state(db)["file.last_error"] == "x"


def test_symlink_loop_is_failure(db, settings):
    t = _target(settings)
    loop = settings.wl_output_dir / "loop"
    t.symlink_to(loop)
    loop.symlink_to(t)
    r = reconcile(db, settings)
    assert r.status == "failed" and "lien" in r.error
    assert _count(db, Actions.FILE_WRITE_FAILED) == 1


def test_lock_file_error_is_failure(db, settings, monkeypatch, tmp_path):
    not_a_dir = tmp_path / "plain-file"
    not_a_dir.write_text("x")
    monkeypatch.setattr(settings, "data_dir", not_a_dir)
    calls = []
    r = reconcile(db, settings, on_failure=lambda d, s, e: calls.append(e))
    assert r.status == "failed" and "verrou" in r.error and calls
    assert get_state(db)["file.last_error"] == r.error


def test_force_result_flags(db, settings, make_user):
    u = make_user()
    _target(settings).write_text("1.2.3.4\n")
    _entry(db, u, "10.0.0.1")
    r = reconcile(db, settings, force=True, actor=u)
    assert (r.status, r.force_logged, r.overwritten) == ("written", True, 1)
    row = db.query(AuditLog).filter_by(action=Actions.FILE_FORCE_OVERWRITE).one()
    assert '"status": "written"' in row.details
    db.commit()
    r = reconcile(db, settings, force=True, actor=u)
    assert (r.status, r.force_logged, r.overwritten) == ("unchanged", False, 0)
