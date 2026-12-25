import hashlib
import hmac
import secrets
import string
import threading
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from sqlalchemy import update

from app.config import Settings, get_settings
from app.models import PasswordHistory, ResetToken, Session, User
from app.timeutil import utcnow

_ph = PasswordHasher()
# argon2 (64 Mio par appel) : au plus 4 calculs simultanés, quel que soit le nombre de requêtes
_argon_slots = threading.BoundedSemaphore(4)


def hash_password(pw: str) -> str:
    with _argon_slots:
        return _ph.hash(pw)


def verify_password(hash_: str, pw: str) -> bool:
    try:
        with _argon_slots:
            return _ph.verify(hash_, pw)
    except (VerificationError, InvalidHashError):
        return False


def recent_hashes(db, user: User, settings) -> list[str]:
    """Hash courant + historique : les `password_history` derniers mots de passe."""
    n = settings.password_history
    if n <= 0:
        return [user.password_hash] if user.password_hash else []
    rows = (db.query(PasswordHistory).filter_by(user_id=user.id)
            .order_by(PasswordHistory.id.desc()).limit(n).all())
    hashes = [r.hash for r in rows]
    if user.password_hash and user.password_hash not in hashes:
        hashes = [user.password_hash] + hashes[: n - 1]
    return hashes


def password_policy_errors(email: str | None, pw: str, hashes: list[str], settings) -> list[str]:
    """Règles de mot de passe sans accès base : les `hashes` (voir `recent_hashes`) sont lus
    avant, pour que les vérifications argon2 se fassent hors de toute transaction."""
    errors = []
    if len(pw) < settings.password_min_length:
        errors.append(
            f"Le mot de passe doit contenir au moins {settings.password_min_length} caractères.")
    if email is not None:
        if pw.strip().lower() == email:
            errors.append("Le mot de passe ne doit pas être égal à l'adresse e-mail.")
        if any(verify_password(h, pw) for h in hashes):
            errors.append(
                f"Le mot de passe doit être différent des {settings.password_history} derniers utilisés.")
    return errors


def check_password_policy(db, user: User | None, pw: str, settings) -> list[str]:
    hashes = []
    if user is not None and user.id is not None:
        hashes = recent_hashes(db, user, settings)
    return password_policy_errors(user.email if user is not None else None, pw, hashes, settings)


def set_password(db, user: User, pw: str, *, must_change: bool,
                 settings: Settings | None = None,
                 keep_session_id: str | None = None,
                 new_hash: str | None = None) -> None:
    """`new_hash` : hash calculé à l'avance (hors transaction) ; sinon calculé ici."""
    keep = max((settings or get_settings()).password_history, 1)
    h = new_hash or hash_password(pw)
    now = utcnow()
    user.password_hash = h
    user.password_changed_at = now
    user.must_change_password = must_change
    db.add(PasswordHistory(user_id=user.id, hash=h, created_at=now))
    db.flush()
    old = (db.query(PasswordHistory).filter_by(user_id=user.id)
           .order_by(PasswordHistory.id.desc()).offset(keep).all())
    for r in old:
        db.delete(r)
    q = db.query(Session).filter(Session.user_id == user.id, Session.revoked.is_(False))
    if keep_session_id is not None:
        q = q.filter(Session.id != keep_session_id)
    q.update({"revoked": True}, synchronize_session=False)
    db.flush()


def generate_temp_password() -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(16))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)):
            return pw


def temp_password_with_hash() -> tuple[str, str]:
    """(mot de passe temporaire, son hash argon2), à calculer hors de toute transaction."""
    pw = generate_temp_password()
    return pw, hash_password(pw)


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def create_reset_token(db, user: User, settings) -> str:
    now = utcnow()
    db.query(ResetToken).filter(ResetToken.user_id == user.id,
                                ResetToken.used_at.is_(None)).update(
        {"used_at": now}, synchronize_session=False)
    token = secrets.token_urlsafe(32)
    db.add(ResetToken(token_hash=_sha256(token), user_id=user.id,
                      expires_at=now + timedelta(minutes=settings.reset_token_minutes)))
    db.flush()
    return token


def consume_reset_token(db, token: str) -> User | None:
    th = _sha256(token)
    now = utcnow()
    res = db.execute(update(ResetToken).where(
        ResetToken.token_hash == th, ResetToken.used_at.is_(None),
        ResetToken.expires_at > now).values(used_at=now))
    if res.rowcount != 1:
        return None
    row = db.get(ResetToken, th)
    db.refresh(row)
    return db.get(User, row.user_id)


def password_expired(user: User, settings) -> bool:
    if settings.password_max_age_days == 0:
        return False
    if user.password_changed_at is None:
        return True
    return utcnow() - user.password_changed_at > timedelta(days=settings.password_max_age_days)


def session_handle(session_id: str, settings: Settings | None = None) -> str:
    """Identifiant opaque (non secret) d'une session, pour l'afficher et la désigner dans une
    requête : HMAC de l'id (hash du jeton) avec SECRET_KEY ; ne révèle ni l'id ni le jeton."""
    key = (settings or get_settings()).secret_key.encode()
    return hmac.new(key, b"session:" + session_id.encode(), hashlib.sha256).hexdigest()[:20]
