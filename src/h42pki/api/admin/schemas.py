"""Hand-written request and response schemas of the admin API (snake_case, ADR-0006).

Tortoise models are never returned directly, and no schema exposes ``encrypted_key``.
"""

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from h42pki.core.crl import RevocationReason
from h42pki.core.inspection import (
    ca_issuers_url,
    crl_distribution_url,
    ocsp_url,
    subject_alternative_names,
)
from h42pki.core.keys import KeyAlgorithm
from h42pki.core.profiles import ProfileSpec, SanType
from h42pki.core.settings_schema import ApplyLevel, Listener
from h42pki.core.validity import MAX_VALIDITY_DAYS, MIN_VALIDITY_DAYS
from h42pki.models import (
    Authority,
    AuthorityStatus,
    Certificate,
    CertificateRequest,
    CertificateStatus,
    Channel,
    KeyBackend,
    KeyPurpose,
    PrivateKey,
    Profile,
    RequestStatus,
)
from h42pki.services.certificates import effective_status
from h42pki.services.issuance import child_of
from h42pki.services.profiles import spec_of
from h42pki.services.settings import SettingView

MAX_CSR_PEM_LENGTH = 65536


class Schema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PrivateKeyCreate(Schema):
    algorithm: KeyAlgorithm


class PrivateKeyOut(Schema):
    id: UUID
    algorithm: KeyAlgorithm
    backend: KeyBackend
    purpose: KeyPurpose
    public_key_pem: str
    created_at: datetime

    @classmethod
    def from_model(cls, key: PrivateKey) -> "PrivateKeyOut":
        public_key = serialization.load_der_public_key(key.public_key_der)
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return cls(
            id=key.id,
            algorithm=key.algorithm,
            backend=key.backend,
            purpose=key.purpose,
            public_key_pem=pem.decode("ascii"),
            created_at=key.created_at,
        )


class SanOut(Schema):
    type: SanType
    value: str


class CertificateOut(Schema):
    id: UUID
    serial_hex: str
    subject_dn: str
    status: CertificateStatus
    not_before: datetime
    not_after: datetime
    sha256_fingerprint: str
    profile: str | None  # None for the root CA certificate
    channel: Channel
    issuer: str | None  # name of the issuing CA; None for the root CA certificate
    issuer_id: UUID | None
    sans: list[SanOut] = Field(description="Subject alternative names, read from the DER.")
    ca_issuers_url: str | None = Field(
        description="AIA caIssuers URL, read from the DER; None when absent."
    )
    ocsp_url: str | None = Field(description="AIA OCSP URL, read from the DER; None when absent.")
    crl_url: str | None = Field(
        description="CRL distribution point, read from the DER; None when absent."
    )
    revoked_at: datetime | None
    revocation_reason: str | None = Field(description="RFC 5280 reason, snake_case.")
    invalidity_date: datetime | None
    has_stored_private_key: bool = Field(
        description="A private key of this certificate is held here (CA, HTTPS server, or a "
        "copy of an EST serverkeygen key, which can be deleted); it is never returned."
    )

    @classmethod
    def from_model(cls, cert: Certificate, *, now: datetime | None = None) -> "CertificateOut":
        """``cert.profile`` and ``cert.issuer`` must be prefetched; ``status`` is effective."""
        parsed = x509.load_der_x509_certificate(cert.der)
        return cls(
            id=cert.id,
            serial_hex=cert.serial_hex,
            subject_dn=cert.subject_dn,
            status=effective_status(cert, now or datetime.now(UTC)),
            not_before=cert.not_before,
            not_after=cert.not_after,
            sha256_fingerprint=cert.sha256_fingerprint,
            profile=cert.profile.name if cert.profile is not None else None,
            channel=cert.channel,
            issuer=cert.issuer.name if cert.issuer is not None else None,
            issuer_id=cert.issuer_id,
            sans=[
                SanOut(type=san.type, value=san.value) for san in subject_alternative_names(parsed)
            ],
            ca_issuers_url=ca_issuers_url(parsed),
            ocsp_url=ocsp_url(parsed),
            crl_url=crl_distribution_url(parsed),
            revoked_at=cert.revoked_at,
            revocation_reason=(
                cert.revocation_reason.name if cert.revocation_reason is not None else None
            ),
            invalidity_date=cert.invalidity_date,
            has_stored_private_key=cert.private_key_id is not None,
        )


class CertificateRevoke(Schema):
    reason: RevocationReason = Field(
        description="RFC 5280 reason; suspension (certificate_hold) does not exist on this CA."
    )
    invalidity_date: AwareDatetime | None = Field(
        default=None,
        description="When the key is known or suspected to have been compromised (not future).",
    )


class CrlOut(Schema):
    authority: str
    crl_number: int
    this_update: datetime
    next_update: datetime
    entries: int = Field(description="Revoked certificates listed (expired ones are left out).")
    url: str | None = Field(description="Where it is published, from the public base URL.")


class CertificateList(Schema):
    items: list[CertificateOut]
    total: int = Field(description="Number of certificates matching the filters.")
    limit: int
    offset: int


def certificate_pem(der: bytes) -> bytes:
    """Convert a DER certificate to PEM (PEM is produced at output time only)."""
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


# --- authority ------------------------------------------------------------------------------


class ParentOut(Schema):
    name: str = Field(description="Local name: certificates do not carry CA names.")
    subject_dn: str
    sha256_fingerprint: str
    url: str | None = Field(description="Where this CA enrolled.")


class ScepRaOut(Schema):
    certificate_id: UUID
    serial_hex: str
    subject_dn: str
    not_after: datetime

    @classmethod
    def from_model(cls, certificate: Certificate) -> "ScepRaOut":
        return cls(
            certificate_id=certificate.id,
            serial_hex=certificate.serial_hex,
            subject_dn=certificate.subject_dn,
            not_after=certificate.not_after,
        )


class AuthorityOut(Schema):
    name: str
    status: AuthorityStatus
    mode: Literal["root", "subordinate"]
    parent: ParentOut | None
    certificate_id: UUID
    subject_dn: str
    sha256_fingerprint: str
    not_before: datetime
    not_after: datetime
    path_length: int | None
    key_algorithm: KeyAlgorithm
    public_base_url: str | None
    crl_enabled: bool  # chosen at creation, never changed (ADR-0017)
    ocsp_enabled: bool
    scep_ra: ScepRaOut | None = Field(
        default=None, description="Current SCEP RA certificate, once SCEP is enabled (ADR-0019)."
    )

    @classmethod
    def from_model(
        cls, authority: Authority, certificate: Certificate, scep_ra: Certificate | None = None
    ) -> "AuthorityOut":
        """``authority.private_key`` and ``parent__certificate`` must be prefetched."""
        assert authority.private_key is not None  # noqa: S101 - set at creation
        parent = authority.parent
        return cls(
            name=authority.name,
            status=authority.status,
            mode="root" if parent is None else "subordinate",
            parent=ParentOut(
                name=parent.name,
                subject_dn=parent.certificate.subject_dn,
                sha256_fingerprint=parent.certificate.sha256_fingerprint,
                url=parent.federation_url,
            )
            if parent is not None
            else None,
            certificate_id=certificate.id,
            subject_dn=certificate.subject_dn,
            sha256_fingerprint=certificate.sha256_fingerprint,
            not_before=certificate.not_before,
            not_after=certificate.not_after,
            path_length=authority.path_length,
            key_algorithm=authority.private_key.algorithm,
            public_base_url=authority.public_base_url,
            crl_enabled=authority.crl_enabled,
            ocsp_enabled=authority.ocsp_enabled,
            scep_ra=ScepRaOut.from_model(scep_ra) if scep_ra is not None else None,
        )


# --- profiles -------------------------------------------------------------------------------


class ProfileOut(ProfileSpec):
    builtin: bool
    enabled: bool = Field(
        description="False when the profile is listed in issuance.disabled_profiles."
    )

    @classmethod
    def from_model(cls, profile: Profile, *, disabled: set[str]) -> "ProfileOut":
        return cls(
            **spec_of(profile).model_dump(),
            builtin=profile.builtin,
            enabled=profile.name not in disabled,
        )


# --- configuration (read-only, ADR-0011) ----------------------------------------------------


class SettingOut(Schema):
    key: str = Field(description="section.name")
    value: Any = Field(description="Effective value (JSON).")
    default: Any = Field(description="Default value defined in the code.")
    origin: Literal["default", "database"]
    level: ApplyLevel = Field(description="How a change is applied: hot, listener or process.")
    listeners: list[Listener] = Field(description="Listeners restarted by a change (listener).")
    description: str
    updated_at: datetime | None
    updated_by: str | None

    @classmethod
    def from_view(cls, view: SettingView) -> "SettingOut":
        return cls(
            key=view.key,
            value=view.value,
            default=view.default,
            origin="database" if view.origin == "database" else "default",
            level=view.apply,
            listeners=list(view.listeners),
            description=view.description,
            updated_at=view.updated_at,
            updated_by=view.updated_by,
        )


class ConfigOut(Schema):
    items: list[SettingOut]


# --- certificate requests -------------------------------------------------------------------


class RequestCreate(Schema):
    csr_pem: str = Field(
        max_length=MAX_CSR_PEM_LENGTH,
        description="PKCS#10 certificate signing request, PEM encoded.",
        examples=["-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"],
    )
    profile: str = Field(description="Name of the profile, see GET /api/v1/profiles.")
    validity_days: int | None = Field(
        default=None,
        ge=MIN_VALIDITY_DAYS,
        le=MAX_VALIDITY_DAYS,
        description="Requested validity in days; the profile default when omitted, at most "
        "the profile maximum.",
    )


class RequestReject(Schema):
    reason: str = Field(min_length=1, max_length=1000)


class RequestOut(Schema):
    id: UUID
    profile: str
    status: RequestStatus
    subject_dn: str
    requested_validity_days: int | None
    requester: str
    channel: Channel
    certificate_id: UUID | None
    invitation_id: UUID | None = Field(
        description="Invitation behind a federation request (enrolment of a child CA)."
    )
    child_name: str | None = Field(description="Name of the child CA of a federation request.")
    validity_truncated: bool | None = Field(
        description="True when not_after was shortened to the CA certificate's not_after."
    )
    ignored_extensions: list[str] = Field(
        description="Extensions present in the CSR and not copied (the profile decides)."
    )
    rejection_reason: str | None
    failure: str | None
    decided_by: str | None
    decided_at: datetime | None
    created_at: datetime

    @classmethod
    def from_model(cls, request: CertificateRequest) -> "RequestOut":
        """``request.profile`` and ``request.invitation`` must be prefetched."""
        metadata = request.metadata
        child = child_of(request)
        return cls(
            id=request.id,
            profile=request.profile.name,
            status=request.status,
            subject_dn=request.subject_dn,
            requested_validity_days=request.requested_validity_days,
            requester=request.requester,
            channel=request.channel,
            certificate_id=request.certificate_id,
            invitation_id=request.invitation.id if request.invitation is not None else None,
            child_name=child.name if child is not None else None,
            validity_truncated=metadata.get("validity_truncated"),
            ignored_extensions=metadata.get("ignored_extensions", []),
            rejection_reason=request.rejection_reason,
            failure=metadata.get("failure"),
            decided_by=request.decided_by,
            decided_at=request.decided_at,
            created_at=request.created_at,
        )


# --- rate limits (ADR-0021) -------------------------------------------------------------------


class RateLimitEntryOut(Schema):
    category: str = Field(description="What is counted (est.auth, acme.new_order...).")
    key: str = Field(description="For whom: client address (IPv6: its /64), account or name.")
    capacity: int | None = Field(description="Events allowed per period; null for a lockout.")
    period_seconds: int | None
    remaining: int = Field(description="Events still allowed now.")
    retry_after: int | None = Field(description="Seconds before the next allowed event.")
    locked_until: datetime | None = Field(description="End of a lockout of an unknown name.")


class LockedCredentialOut(Schema):
    kind: str = Field(description="est_basic or scep_challenge.")
    identifier: str = Field(description="EST user name or SCEP challenge ID.")
    failed_attempts: int
    locked_until: datetime


class RateLimitsOut(Schema):
    """Counters of this server process (lost at restart) and lockouts stored in the database."""

    entries: list[RateLimitEntryOut]
    locked_credentials: list[LockedCredentialOut]
