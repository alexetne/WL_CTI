import logging
from datetime import timedelta

import pytest

from app import mailer
from app.audit import Actions, log_event
from app.models import AppState, AuditLog, MailOutbox
from app.services import digest
from app.timeutil import utcnow


def _state(db, key):
    row = db.get(AppState, key)
    return row.value if row else None


@pytest.fixture
def admin(make_user):
    return make_user(role="Admin", email="admin@example.com")


@pytest.fixture
def smtp(settings):
    return settings.model_copy(update={"smtp_host": "smtp.test"})


def _ok(sent):
    return lambda msg: sent.append(msg)


def _boom(msg):
    raise OSError("connexion refusée")


def test_queue_never_raises_on_bad_template_ctx(db, caplog):
    with caplog.at_level(logging.ERROR):
        mailer.queue(db, ["a@example.com"], "expiry_notice")  # contexte incomplet
        mailer.queue(db, ["a@example.com"], "inexistant")
    db.commit()
    assert db.query(MailOutbox).count() == 0
    assert "expiry_notice" in caplog.text and "inexistant" in caplog.text
    assert "UndefinedError" in caplog.text and "TemplateNotFound" in caplog.text


def test_queue_one_row_per_recipient_without_duplicates(db):
    mailer.queue(db, ["a@example.com", "A@example.com", "b@example.com"], "file_failure", error="x")
    assert db.in_transaction()
    db.commit()
    rows = db.query(MailOutbox).order_by(MailOutbox.to_addr).all()
    assert [r.to_addr for r in rows] == ["a@example.com", "b@example.com"]
    assert rows[0].subject.startswith("[WL CTI]") and "\n" not in rows[0].subject
    assert "x" in rows[0].body


def test_send_pending_sends_and_records(db, smtp):
    mailer.queue(db, ["a@example.com"], "file_failure", error="boom")
    db.commit()
    sent = []
    assert mailer.send_pending(db, smtp, transport=_ok(sent)) == 1
    assert len(sent) == 1
    assert sent[0]["To"] == "a@example.com" and sent[0]["From"] == smtp.mail_from
    assert sent[0]["Subject"].startswith("[WL CTI]")
    row = db.query(MailOutbox).one()
    assert row.sent_at is not None and row.attempts == 1
    assert _state(db, "mail.last_ok_at")
    assert _state(db, "mail.last_error") == ""
    assert db.query(AuditLog).filter_by(action=Actions.MAIL_SENT).count() == 1
    db.rollback()
    assert mailer.send_pending(db, smtp, transport=_ok(sent)) == 0  # rien de plus à envoyer


def test_send_pending_retries_then_gives_up(db, smtp, monkeypatch):
    mailer.queue(db, ["a@example.com"], "file_failure", error="boom")
    db.commit()
    now = [utcnow()]
    monkeypatch.setattr(mailer, "utcnow", lambda: now[0])
    calls = []

    def failing(msg):
        calls.append(1)
        raise OSError("connexion refusée")

    for _ in range(15):
        mailer.send_pending(db, smtp, transport=failing)
        now[0] += timedelta(days=2)
    row = db.query(MailOutbox).one()
    assert len(calls) == 10 and row.attempts == 10
    assert row.sent_at is None and "connexion refusée" in row.last_error
    assert db.query(AuditLog).filter_by(action=Actions.MAIL_FAILED).count() == 1
    assert "connexion refusée" in _state(db, "mail.last_error")


def test_backoff_waits_two_pow_attempts_minutes(db, smtp, monkeypatch):
    mailer.queue(db, ["a@example.com"], "file_failure", error="boom")
    db.commit()
    now = [utcnow()]
    monkeypatch.setattr(mailer, "utcnow", lambda: now[0])
    calls = []

    def failing(msg):
        calls.append(1)
        raise OSError("x")

    mailer.send_pending(db, smtp, transport=failing)  # tentative 1, prochaine dans 2 min
    now[0] += timedelta(minutes=1, seconds=59)
    mailer.send_pending(db, smtp, transport=failing)
    assert len(calls) == 1
    now[0] += timedelta(seconds=2)
    mailer.send_pending(db, smtp, transport=failing)  # tentative 2, prochaine dans 4 min
    now[0] += timedelta(minutes=3)
    mailer.send_pending(db, smtp, transport=failing)
    assert len(calls) == 2
    now[0] += timedelta(minutes=1)
    mailer.send_pending(db, smtp, transport=failing)
    assert len(calls) == 3


def test_send_pending_holds_no_transaction_while_sending(db, smtp):
    mailer.queue(db, ["a@example.com", "b@example.com"], "file_failure", error="boom")
    db.commit()
    seen = []

    def transport(msg):
        seen.append(db.in_transaction())

    mailer.send_pending(db, smtp, transport=transport)
    assert seen == [False, False]
    assert not db.in_transaction()


def test_one_failure_does_not_block_other_mails(db, smtp):
    mailer.queue(db, ["bad@example.com", "ok@example.com"], "file_failure", error="boom")
    db.commit()
    sent = []

    def transport(msg):
        if msg["To"] == "bad@example.com":
            raise OSError("refus")
        sent.append(msg)

    assert mailer.send_pending(db, smtp, transport=transport) == 1
    assert [m["To"] for m in sent] == ["ok@example.com"]


def test_unconfigured_smtp_leaves_rows_pending(db, settings):
    mailer.queue(db, ["a@example.com"], "file_failure", error="boom")
    db.commit()
    sent = []
    assert mailer.send_pending(db, settings, transport=_ok(sent)) == 0
    assert sent == []
    row = db.query(MailOutbox).one()
    assert row.sent_at is None and row.attempts == 0
    assert _state(db, "mail.last_error") == "SMTP non configuré"


def test_file_alert_throttled_hourly(db, admin, monkeypatch):
    now = [utcnow()]
    monkeypatch.setattr(mailer, "utcnow", lambda: now[0])
    mailer.alert_file_failure(db, None, "disque plein")
    assert not db.in_transaction()
    assert db.query(MailOutbox).count() == 1
    assert db.query(MailOutbox).one().to_addr == "admin@example.com"
    assert _state(db, "mail.file_alert_at")
    mailer.alert_file_failure(db, None, "disque plein")
    assert db.query(MailOutbox).count() == 1
    now[0] += timedelta(minutes=61)
    mailer.alert_file_failure(db, None, "disque plein")
    assert db.query(MailOutbox).count() == 2


def test_file_blocked_alert_throttled_hourly(db, admin, monkeypatch):
    now = [utcnow()]
    monkeypatch.setattr(mailer, "utcnow", lambda: now[0])
    mailer.alert_file_blocked(db, None, 3)
    mailer.alert_file_blocked(db, None, 3)
    rows = db.query(MailOutbox).all()
    assert len(rows) == 1 and "3" in rows[0].body
    assert _state(db, "mail.file_blocked_alert_at")
    now[0] += timedelta(minutes=61)
    mailer.alert_file_blocked(db, None, 4)
    assert db.query(MailOutbox).count() == 2


def test_file_alert_without_admin_does_not_start_throttle(db):
    mailer.alert_file_failure(db, None, "x")
    assert db.query(MailOutbox).count() == 0
    assert _state(db, "mail.file_alert_at") is None


def test_digest_skips_when_empty(db, admin):
    assert digest.build_and_queue(db, None) is False
    assert db.query(MailOutbox).count() == 0


def test_digest_groups_last_24h_and_mails_each_admin(db, admin, make_user):
    make_user(role="Admin", email="admin2@example.com")
    log_event(db, actor=admin, action=Actions.ENTRY_ADDED, target="10.0.0.1")
    log_event(db, actor=admin, action=Actions.ENTRY_ADDED, target="10.0.0.2")
    log_event(db, actor=admin, action=Actions.FILE_BLOCKED, target="whitelist.txt")
    log_event(db, actor=admin, action=Actions.ENTRY_EXPIRED, target="10.9.9.9")  # hors liste
    old = log_event(db, actor=admin, action=Actions.ENTRY_REMOVED, target="10.1.1.1")
    old.ts = utcnow() - timedelta(hours=25)
    db.commit()
    assert digest.build_and_queue(db, None) is True
    assert not db.in_transaction()
    rows = db.query(MailOutbox).order_by(MailOutbox.to_addr).all()
    assert [r.to_addr for r in rows] == ["admin2@example.com", "admin@example.com"]
    body = rows[0].body
    assert "10.0.0.1" in body and "10.0.0.2" in body and "whitelist.txt" in body
    assert "10.9.9.9" not in body and "10.1.1.1" not in body


def test_account_created_mail_has_no_password(db):
    mailer.queue(db, ["new@example.com"], "account_created", name="Nouvel", email="new@example.com",
                 password="S3cret!pass")
    db.commit()
    row = db.query(MailOutbox).one()
    assert "S3cret" not in row.body and "S3cret" not in row.subject
    assert "/login" in row.body


def test_password_reset_mail_has_only_the_link(db, settings):
    mailer.queue(db, ["u@example.com"], "password_reset", token="tok123", password="S3cret!pass")
    db.commit()
    row = db.query(MailOutbox).one()
    assert f"{settings.app_base_url}/reset/tok123" in row.body
    assert "S3cret" not in row.body


@pytest.mark.parametrize("template,ctx,needle", [
    ("expiry_notice", dict(value="10.0.0.1", date="01/01/2027", entry_id=7), "/entries/7"),
    ("entry_review_due", dict(value="10.0.0.1", deadline="01/01/2027", entry_id=7), "/entries/7"),
    ("entry_escalated", dict(value="10.0.0.1", author="a@x.fr", entry_id=7), "/entries/7"),
    ("user_review_due", dict(user_name="A", user_email="a@x.fr", deadline="01/01/2027"), "/admin/user-reviews"),
    ("file_failure", dict(error="e"), "/status"),
    ("file_blocked", dict(extra_count=2), "/status"),
    ("admin_digest", dict(groups=[dict(label="Ajouts", count=1, lines=["10.0.0.1"], more=0)]),
     "10.0.0.1"),
])
def test_templates_render_with_base_url_link(db, settings, template, ctx, needle):
    mailer.queue(db, ["a@example.com"], template, **ctx)
    db.commit()
    row = db.query(MailOutbox).one()
    assert row.subject and "\n" not in row.subject and row.body.strip()
    assert needle in row.body
    if needle.startswith("/"):
        assert settings.app_base_url + needle in row.body


def test_smtp_tls_setting_modes(settings):
    from app.config import Settings
    assert Settings(_env_file=None, smtp_tls="ssl").smtp_tls == "ssl"
    assert Settings(_env_file=None, smtp_tls="true").smtp_tls == "starttls"
    assert Settings(_env_file=None, smtp_tls="false").smtp_tls == "none"
    with pytest.raises(ValueError):
        Settings(_env_file=None, smtp_tls="bizarre")


@pytest.mark.parametrize("mode,cls,starttls", [
    ("starttls", "SMTP", True), ("ssl", "SMTP_SSL", False), ("none", "SMTP", False)])
def test_default_transport_uses_smtplib(settings, monkeypatch, mode, cls, starttls):
    events = []

    class Fake:
        def __init__(self, host, port, timeout=None, **kw):
            events.append((cls_name, host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, **kw):
            events.append("starttls")

        def login(self, u, p):
            events.append(("login", u, p))

        def send_message(self, msg):
            events.append("send")

    cls_name = cls
    monkeypatch.setattr(mailer.smtplib, "SMTP", type("S", (Fake,), {}))
    monkeypatch.setattr(mailer.smtplib, "SMTP_SSL", type("SS", (Fake,), {}))
    s = settings.model_copy(update={"smtp_host": "h", "smtp_port": 25, "smtp_tls": mode,
                                    "smtp_user": "u", "smtp_password": "p"})
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["To"] = "a@x.fr"
    msg.set_content("x")
    mailer._smtp_transport(s)(msg)
    assert events[0] == (cls, "h", 25, 10)
    assert ("starttls" in events) is starttls
    assert ("login", "u", "p") in events and events[-1] == "send"


def test_queue_sanitizes_subject_and_drops_bad_recipients(db, caplog):
    with caplog.at_level(logging.WARNING):
        mailer.queue(db, ["ok@example.com", "evil@example.com\nBcc: x@y.z", "a\u2028b@example.com"],
                     "expiry_notice", value="10.0.0.1\r\nX-Evil: 1", date="d", entry_id=1)
    db.commit()
    rows = db.query(MailOutbox).all()
    assert [r.to_addr for r in rows] == ["ok@example.com"]
    assert not any(c in rows[0].subject for c in "\r\n\u2028")
    assert "evil@example.com" in caplog.text


def test_hostile_row_does_not_block_others(db, smtp):
    db.add(MailOutbox(to_addr="bad@example.com\nBcc: x@y.z", subject="s", body="b"))
    db.add(MailOutbox(to_addr="ok@example.com", subject="s\r\nX: y", body="b"))
    db.add(MailOutbox(to_addr="good@example.com", subject="s", body="b"))
    db.commit()
    sent = []
    assert mailer.send_pending(db, smtp, transport=_ok(sent)) == 1
    assert [m["To"] for m in sent] == ["good@example.com"]
    rows = {r.to_addr: r for r in db.query(MailOutbox)}
    assert rows["bad@example.com\nBcc: x@y.z"].attempts == 1
    assert rows["bad@example.com\nBcc: x@y.z"].last_error
    assert rows["ok@example.com"].attempts == 1
