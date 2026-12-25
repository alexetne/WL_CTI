import re
from pathlib import Path

from app.config import Settings

ROOT = Path(__file__).resolve().parent.parent


def _env_example_keys() -> set[str]:
    keys = set()
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#?\s*([A-Z][A-Z0-9_]*)=", line)
        if m:
            keys.add(m.group(1).lower())
    # variable lue par docker compose seulement, pas par l'application
    keys -= {"wl_host_output_dir", "wl_uid", "wl_gid"}
    return keys


def test_env_example_covers_all_settings():
    assert _env_example_keys() == set(Settings.model_fields)


def test_settings_defaults_match_spec(monkeypatch):
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    s = Settings(_env_file=None)
    assert s.wl_output_filename == "whitelist.txt"
    assert s.wl_include_ipv6 is True
    assert s.tz == "Europe/Paris"
    assert s.expiry_notice_days == 3
    assert s.review_interval_days == 90
    assert s.review_grace_days == 14
    assert s.warn_prefix_v4 == 16
    assert s.warn_prefix_v6 == 48
    assert s.default_ttl_days == 7
    assert s.feed_enabled is False
    assert s.feed_allowed_ips == []
    assert s.feed_token == ""
    assert s.trusted_proxies == []
    assert s.cookie_secure is True
    assert s.user_review_interval_days == 90
    assert s.user_review_grace_days == 14
    assert s.inactivity_suspend_days == 90
    assert s.login_max_failures == 5
    assert s.lockout_minutes == 15
    assert s.reset_token_minutes == 30
    assert s.password_min_length == 12
    assert s.password_history == 5
    assert s.password_max_age_days == 0
    assert s.session_idle_minutes == 60
    assert s.data_dir == Path("./data")
    assert s.log_dir == Path("./logs")
    assert s.scheduler_enabled is True
    assert s.bootstrap_admin_email == "" and s.bootstrap_admin_password == ""
    assert s.smtp_port == 587 and s.smtp_tls == "starttls"
