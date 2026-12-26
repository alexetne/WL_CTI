from datetime import timedelta

from app.models import ResetToken, Session
from app.security import (check_password_policy, consume_reset_token,
                          create_reset_token, generate_temp_password,
                          hash_password, password_expired, set_password,
                          verify_password)
from app.timeutil import utcnow


def test_hash_and_verify():
    h = hash_password("secret-pass-123")
    assert h != "secret-pass-123"
    assert verify_password(h, "secret-pass-123")
    assert not verify_password(h, "autre")
    assert not verify_password("pas-un-hash", "x")


def test_policy_min_length(db, settings, make_user):
    u = make_user()
    assert check_password_policy(db, u, "a" * 11, settings)
    assert check_password_policy(db, u, "a" * 12, settings) == []


def test_policy_rejects_email(db, settings, make_user):
    u = make_user(email="longemail@example.com")
    assert check_password_policy(db, u, "LongEmail@Example.com", settings)
    assert check_password_policy(db, None, "x" * 12, settings) == []


def test_policy_history_rejects_last_5(db, settings, make_user):
    u = make_user()
    pws = [f"password-number-{i}" for i in range(1, 7)]
    for p in pws:
        set_password(db, u, p, must_change=False)
    db.commit()
    for p in pws[1:]:  # les 5 derniers, courant inclus
        assert check_password_policy(db, u, p, settings)
    assert check_password_policy(db, u, pws[0], settings) == []


def test_policy_rejects_current_hash_without_history(db, settings, make_user):
    u = make_user(password_hash=hash_password("current-password-1"))
    assert check_password_policy(db, u, "current-password-1", settings)


def test_set_password_revokes_sessions(db, make_user):
    u = make_user()
    other = make_user()
    for sid, uid in (("s1", u.id), ("s2", u.id), ("s3", other.id)):
        db.add(Session(id=sid, user_id=uid, csrf_token="c"))
    db.commit()
    set_password(db, u, "new-password-123", must_change=True)
    db.commit()
    assert verify_password(u.password_hash, "new-password-123")
    assert u.must_change_password is True
    assert u.password_changed_at is not None
    assert {s.id: s.revoked for s in db.query(Session)} == {"s1": True, "s2": True, "s3": False}


def test_generate_temp_password(settings):
    a, b = generate_temp_password(), generate_temp_password()
    assert len(a) == 16 and a != b
    assert check_password_policy(None, None, a, settings) == []


def test_reset_token_single_use_and_expiry(db, settings, make_user):
    u = make_user()
    tok = create_reset_token(db, u, settings)
    db.commit()
    row = db.query(ResetToken).one()
    assert row.token_hash != tok
    assert consume_reset_token(db, "inconnu") is None
    assert consume_reset_token(db, tok).id == u.id
    assert consume_reset_token(db, tok) is None

    tok2 = create_reset_token(db, u, settings)
    db.query(ResetToken).filter_by(used_at=None).one().expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert consume_reset_token(db, tok2) is None


def test_password_expiry_disabled_by_default(settings, make_user):
    u = make_user(password_changed_at=utcnow() - timedelta(days=9999))
    assert password_expired(u, settings) is False


def test_password_expiry_enabled(settings, make_user):
    s = settings.model_copy(update={"password_max_age_days": 90})
    assert password_expired(make_user(password_changed_at=None), s) is True
    assert password_expired(make_user(password_changed_at=utcnow() - timedelta(days=91)), s) is True
    assert password_expired(make_user(password_changed_at=utcnow() - timedelta(days=10)), s) is False


def test_set_password_keeps_given_session(db, make_user):
    u = make_user()
    for sid in ("a", "b"):
        db.add(Session(id=sid, user_id=u.id, csrf_token="c"))
    db.commit()
    set_password(db, u, "new-password-123", must_change=False, keep_session_id="a")
    db.commit()
    assert {s.id: s.revoked for s in db.query(Session)} == {"a": False, "b": True}


def test_new_reset_token_invalidates_older(db, settings, make_user):
    u = make_user()
    t1 = create_reset_token(db, u, settings)
    t2 = create_reset_token(db, u, settings)
    db.commit()
    assert consume_reset_token(db, t1) is None
    assert consume_reset_token(db, t2).id == u.id


def test_current_password_refused_with_history_zero(db, settings, make_user):
    s = settings.model_copy(update={"password_history": 0})
    u = make_user()
    set_password(db, u, "current-password-1", must_change=False, settings=s)
    db.commit()
    assert check_password_policy(db, u, "current-password-1", s)
    assert check_password_policy(db, u, "other-password-12", s) == []


def test_history_pruned(db, settings, make_user):
    from app.models import PasswordHistory
    u = make_user()
    for i in range(8):
        set_password(db, u, f"password-number-{i}", must_change=False, settings=settings)
    db.commit()
    assert db.query(PasswordHistory).filter_by(user_id=u.id).count() == settings.password_history
