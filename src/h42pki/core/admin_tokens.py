"""Admin API tokens and roles (ADR-0022). Pure.

A token is ``h42adm_`` followed by 256 random bits in base64url. Only its SHA-256 is stored: a
slow hash only helps against guessable secrets. The prefix appears in this module only, like
``h42fed_`` in ``core.federation``.
"""

import base64
import hashlib
import hmac
import re
import secrets
from enum import StrEnum

_PREFIX = "h42adm_"
_SECRET_BYTES = 32
_TOKEN = re.compile(r"h42adm_[A-Za-z0-9_-]{43}")  # base64url of 32 bytes, no padding
SHOWN_PREFIX_LENGTH = len(_PREFIX) + 6  # shown in lists, enough to tell tokens apart
NAME_PATTERN = r"[a-z0-9][a-z0-9-]{0,63}"
MAX_EXPIRES_IN_DAYS = 3650


class Role(StrEnum):
    """Cumulative roles: each one includes the ones before it."""

    READ = "read"
    OPERATOR = "operator"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return _RANKS[self]

    def satisfies(self, needed: "Role") -> bool:
        return self.rank >= needed.rank


_RANKS = {Role.READ: 1, Role.OPERATOR: 2, Role.ADMIN: 3}


def new_token() -> str:
    """A new token, in clear: shown once, when created. Never log it."""
    secret = base64.urlsafe_b64encode(secrets.token_bytes(_SECRET_BYTES)).rstrip(b"=").decode()
    return f"{_PREFIX}{secret}"


def is_well_formed(text: str) -> bool:
    return _TOKEN.fullmatch(text) is not None


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def hash_matches(token: str, stored_hash: str) -> bool:
    """Constant-time comparison of the hash of ``token`` with a stored hash."""
    return hmac.compare_digest(hash_token(token), stored_hash)


def shown_prefix(token: str) -> str:
    """The beginning of a token, kept in clear to recognise it (``h42adm_AbCdEf``)."""
    return token[:SHOWN_PREFIX_LENGTH]
