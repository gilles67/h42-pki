"""Tokens of the admin API (ADR-0022): only the SHA-256 of a token is stored."""

from tortoise import fields

from h42pki.core.admin_tokens import Role
from h42pki.models.base import TimestampedModel


class AdminToken(TimestampedModel):
    name = fields.CharField(max_length=64, unique=True)
    role = fields.CharEnumField(Role, max_length=16)
    prefix = fields.CharField(max_length=16)  # h42adm_ + 6 characters, to recognise it
    token_hash = fields.CharField(max_length=64, unique=True)  # SHA-256, never returned
    created_by = fields.CharField(max_length=128)
    expires_at = fields.DatetimeField(null=True)  # null: never expires
    last_used_at = fields.DatetimeField(null=True)  # updated at most once a minute
    revoked_at = fields.DatetimeField(null=True)

    class Meta:
        table = "admin_token"
        ordering = ["name"]
