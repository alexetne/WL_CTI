from datetime import date, datetime, time, timezone
from zoneinfo import ZoneInfo

from app.config import get_settings


def _tz() -> ZoneInfo:
    return ZoneInfo(get_settings().tz)


def utcnow() -> datetime:
    """Maintenant en UTC, naïf (format de stockage)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_local(dt: datetime) -> datetime:
    """UTC naïf -> heure locale (TZ des réglages), aware."""
    return dt.replace(tzinfo=timezone.utc).astimezone(_tz())


def end_of_day_local(d: date) -> datetime:
    """23:59:59 locale du jour donné, en UTC naïf."""
    local = datetime.combine(d, time(23, 59, 59), tzinfo=_tz())
    return local.astimezone(timezone.utc).replace(tzinfo=None)


def start_of_day_local(d: date) -> datetime:
    """00:00 locale du jour donné, en UTC naïf."""
    local = datetime.combine(d, time(0, 0), tzinfo=_tz())
    return local.astimezone(timezone.utc).replace(tzinfo=None)
