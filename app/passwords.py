"""Password hashing (Argon2id) and new-password policy (SEC-01)."""
import os
from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from werkzeug.security import check_password_hash

# argon2-cffi's PasswordHasher uses Argon2id by default (RFC 9106 low-memory profile).
_hasher = PasswordHasher()

MIN_LENGTH = 12
COMMON_PASSWORDS_FILE = os.path.join(os.path.dirname(__file__), "common_passwords.txt")

# A fixed Argon2id hash used to spend the same time verifying when the username
# is unknown or the account is locked, so response timing does not reveal which.
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")


def hash_password(password):
    """Return an Argon2id hash of password."""
    return _hasher.hash(password)


def is_argon2id_hash(stored_hash):
    return bool(stored_hash) and stored_hash.startswith("$argon2id$")


def verify_password(stored_hash, password):
    """Check password against stored_hash.

    Accepts Argon2id hashes and, for upgrade on login, legacy Werkzeug hashes
    (pbkdf2/scrypt). Returns True or False; never raises for a bad hash.
    """
    if not stored_hash:
        return False
    if stored_hash.startswith("$argon2"):
        try:
            return _hasher.verify(stored_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    try:
        return check_password_hash(stored_hash, password)
    except (ValueError, TypeError):
        return False


def needs_upgrade(stored_hash):
    """True if the stored hash is not Argon2id or uses outdated parameters."""
    if not is_argon2id_hash(stored_hash):
        return True
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except (InvalidHashError, ValueError):
        return True


def dummy_verify(password):
    """Spend roughly one Argon2id verification of time; always returns False."""
    try:
        _hasher.verify(_DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass
    return False


@lru_cache(maxsize=1)
def _common_passwords():
    with open(COMMON_PASSWORDS_FILE, encoding="utf-8") as f:
        return frozenset(line.strip().lower() for line in f if line.strip())


def validate_new_password(password):
    """Return an error message if password breaks the policy, else None."""
    if password is None or len(password) < MIN_LENGTH:
        return f"Password must be at least {MIN_LENGTH} characters."
    if password.lower() in _common_passwords():
        return "That password is too common. Please choose a different one."
    return None
