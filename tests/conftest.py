import itertools

import pytest
from fastapi.testclient import TestClient

from app import config, db as dbmod
from app.config import Settings
from app.policy import seed_roles
from app.models import Role, Scope, Team, TeamMember, User

_seq = itertools.count(1)


@pytest.fixture
def settings(tmp_path, monkeypatch):
    for k in ("FEED_ALLOWED_IPS", "TRUSTED_PROXIES", "TZ", "DEFAULT_TTL_DAYS"):
        monkeypatch.delenv(k, raising=False)
    s = Settings(
        _env_file=None,
        tz="Europe/Paris",
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
        wl_output_dir=tmp_path / "wl",
        scheduler_enabled=False,
        cookie_secure=False,
        secret_key="cle-de-test-" + "x" * 32,
    )
    for d in (s.data_dir, s.log_dir, s.wl_output_dir):
        d.mkdir(parents=True, exist_ok=True)
    config.set_settings(s)
    yield s
    config.set_settings(None)


@pytest.fixture
def db(settings):
    dbmod.init_db(f"sqlite:///{settings.data_dir / 'wl.db'}")
    session = dbmod.SessionLocal()
    yield session
    session.close()
    dbmod.engine.dispose()


@pytest.fixture
def client(settings, db):
    from app.main import create_app
    app = create_app(settings)
    app.dependency_overrides[config.get_settings] = lambda: settings
    with TestClient(app) as c:
        yield c


@pytest.fixture
def make_team(db):
    def _make(name=None, scopes=(), **attrs):
        t = Team(name=name or f"team{next(_seq)}", **attrs)
        db.add(t)
        db.flush()
        for cidr in scopes:
            db.add(Scope(cidr=cidr, team_id=t.id))
        db.commit()
        return t
    return _make


@pytest.fixture
def make_user(db):
    def _make(role="Contributeur", teams=(), **attrs):
        seed_roles(db)
        r = db.query(Role).filter_by(name=role).one_or_none()
        if r is None:
            r = Role(name=role)
            db.add(r)
            db.flush()
        attrs.setdefault("email", f"user{next(_seq)}@example.com")
        attrs.setdefault("name", "Test User")
        u = User(role_id=r.id, **attrs)
        db.add(u)
        db.flush()
        for t in teams:
            db.add(TeamMember(team_id=t.id, user_id=u.id))
        db.commit()
        return u
    return _make


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    from app.web.deps import rate_limiter
    rate_limiter.reset()
    yield
    rate_limiter.reset()
