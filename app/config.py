from pathlib import Path
from typing import Annotated

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

    # fichier et application
    wl_output_dir: Path = Path("./wl")
    wl_output_filename: str = "whitelist.txt"
    wl_include_ipv6: bool = True
    app_base_url: str = "http://localhost:8000"
    secret_key: str = "change-me"
    tz: str = "Europe/Paris"
    # admin initial
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""
    # mails
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_tls: str = "starttls"  # starttls | ssl | none
    mail_from: str = "wl-cti@localhost"
    # TTL, revues, avertissements
    expiry_notice_days: int = 3
    review_interval_days: int = 90
    review_grace_days: int = 14
    warn_prefix_v4: int = 16
    warn_prefix_v6: int = 48
    default_ttl_days: int = 7
    # flux HTTP du fichier
    feed_enabled: bool = False
    feed_allowed_ips: Annotated[list[str], NoDecode] = []
    feed_token: str = ""
    # réseau
    trusted_proxies: Annotated[list[str], NoDecode] = []
    cookie_secure: bool = True
    # comptes et sessions
    user_review_interval_days: int = 90
    user_review_grace_days: int = 14
    inactivity_suspend_days: int = 90
    login_max_failures: int = 5
    lockout_minutes: int = 15
    reset_token_minutes: int = 30
    password_min_length: int = 12
    password_history: int = 5
    password_max_age_days: int = 0
    session_idle_minutes: int = 60
    # ajouts propres au plan
    data_dir: Path = Path("./data")
    log_dir: Path = Path("./logs")
    scheduler_enabled: bool = True

    @field_validator("smtp_tls", mode="before")
    @classmethod
    def _smtp_tls_mode(cls, v):
        if isinstance(v, bool):
            return "starttls" if v else "none"
        v = str(v).strip().lower()
        if v in ("true", "1", "yes", "on", ""):
            return "starttls"
        if v in ("false", "0", "no", "off"):
            return "none"
        if v not in ("starttls", "ssl", "none"):
            raise ValueError("SMTP_TLS doit valoir starttls, ssl ou none")
        return v

    @field_validator("feed_allowed_ips", "trusted_proxies", mode="before")
    @classmethod
    def _split_csv(cls, v):
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def set_settings(s: Settings | None) -> None:
    """Surcharge (ou réinitialise avec None) les réglages en cache, pour les tests."""
    global _settings
    _settings = s
