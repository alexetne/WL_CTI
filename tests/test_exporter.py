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
        r2 = reconcile(db, settings, on_failure=lambda d, s, e: calls.append(e))
    finally:
        settings.wl_output_dir.chmod(0o700)
    assert r.status == "failed" and r.error and r2.status == "failed"
    assert _target(settings).read_text() == "10.0.0.1\n"
    assert get_state(db)["file.last_error"]
    assert len(calls) == 2  # le mailer limite lui-même
    assert _count(db, Actions.FILE_WRITE_FAILED) == 1  # message identique : pas de doublon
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
