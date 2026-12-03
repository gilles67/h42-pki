"""core.admin_tokens: token format, hash and roles (ADR-0022)."""

import re

from h42pki.core.admin_tokens import (
    NAME_PATTERN,
    Role,
    hash_matches,
    hash_token,
    is_well_formed,
    new_token,
    shown_prefix,
)


def test_format() -> None:
    token = new_token()

    assert re.fullmatch(r"h42adm_[A-Za-z0-9_-]{43}", token)
    assert is_well_formed(token) and token != new_token()
    assert shown_prefix(token) == token[:13]


def test_malformed() -> None:
    token = new_token()

    for text in (
        "",
        "h42adm_",
        token[:-1],
        token + "x",
        token.replace("h42adm_", "h42fed_"),
        token[:-1] + "=",
        f" {token}",
    ):
        assert not is_well_formed(text), text


def test_hash() -> None:
    token = new_token()

    assert len(hash_token(token)) == 64 and token not in hash_token(token)
    assert hash_matches(token, hash_token(token))
    assert not hash_matches(new_token(), hash_token(token))


def test_roles_are_cumulative() -> None:
    assert Role.ADMIN.satisfies(Role.OPERATOR) and Role.ADMIN.satisfies(Role.READ)
    assert Role.OPERATOR.satisfies(Role.READ) and Role.OPERATOR.satisfies(Role.OPERATOR)
    assert not Role.OPERATOR.satisfies(Role.ADMIN) and not Role.READ.satisfies(Role.OPERATOR)


def test_names() -> None:
    assert re.fullmatch(NAME_PATTERN, "ci-deploy-1")
    for name in ("", "-x", "Upper", "a b", "x" * 65):
        assert not re.fullmatch(NAME_PATTERN, name), name
