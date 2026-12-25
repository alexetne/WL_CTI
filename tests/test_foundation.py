from datetime import date, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.models import Entry
from app.timeutil import end_of_day_local


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_sqlite_wal_enabled(db):
    assert db.execute(text("PRAGMA journal_mode")).scalar() == "wal"


def test_active_value_unique_but_history_allowed(db, make_user, make_team):
    u, t = make_user(), make_team()
    db.add(Entry(value="10.0.0.1", ip_version=4, author_id=u.id, team_id=t.id, reason="x", kind="perm", status="removed"))
    db.add(Entry(value="10.0.0.1", ip_version=4, author_id=u.id, team_id=t.id, reason="x", kind="perm", status="active"))
    db.commit()
    db.add(Entry(value="10.0.0.1", ip_version=4, author_id=u.id, team_id=t.id, reason="x", kind="perm", status="active"))
    with pytest.raises(IntegrityError):
        db.commit()


def test_end_of_day_local_across_dst(settings):
    assert end_of_day_local(date(2027, 3, 28)) == datetime(2027, 3, 28, 21, 59, 59)  # CEST, UTC+2
    assert end_of_day_local(date(2027, 1, 10)) == datetime(2027, 1, 10, 22, 59, 59)  # CET, UTC+1


def test_settings_csv_lists(monkeypatch):
    from app.config import Settings
    monkeypatch.setenv("FEED_ALLOWED_IPS", "10.0.0.1, 10.0.0.0/24")
    monkeypatch.setenv("TRUSTED_PROXIES", "")
    monkeypatch.delenv("TZ", raising=False)
    monkeypatch.delenv("DEFAULT_TTL_DAYS", raising=False)
    s = Settings(_env_file=None)
    assert s.feed_allowed_ips == ["10.0.0.1", "10.0.0.0/24"]
    assert s.trusted_proxies == []
    assert s.tz == "Europe/Paris" and s.default_ttl_days == 7
