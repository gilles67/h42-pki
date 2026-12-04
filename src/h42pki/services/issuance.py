"""Certificate requests and issuance: the only way to get a certificate signed by the CA."""

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from tortoise.expressions import Q
from tortoise.transactions import in_transaction

from h42pki.core.csr import ParsedCsr, build_csr, parse_csr, rebuild_csr
from h42pki.core.federation import SubCaConstraints, constrain_sub_ca
from h42pki.core.issuance import build_issued, plan_issuance
from h42pki.core.keys import KeyAlgorithm, spki_der
from h42pki.core.names import rfc4514
from h42pki.core.profiles import SERVICE_TLS_PROFILE, SUB_CA_PROFILE, ProfileSpec
from h42pki.core.publication import (
    ca_certificate_url,
    crl_url,
    ocsp_url,
    validate_authority_name,
)
from h42pki.errors import (
    Conflict,
    Forbidden,
    H42Error,
    MissingPassphrase,
    NoActiveAuthority,
    Unprocessable,
)
from h42pki.keystore import KEY_OPERATIONS_REQUIREMENT, KeyStore, StoredKey
from h42pki.models import (
    AuditLog,
    Authority,
    AuthorityKind,
    AuthorityStatus,
    Certificate,
    CertificateRequest,
    CertificateStatus,
    Channel,
    KeyPurpose,
    PrivateKey,
    Profile,
    RequestStatus,
)
from h42pki.services.authority import AuthorityService
from h42pki.services.profiles import ProfileService, spec_of
from h42pki.services.settings import SettingsService
from h42pki.services.x509_fields import signed_fields

log = logging.getLogger(__name__)

CA_ROLE_REQUIRED = "a CA certificate (profile sub_ca) needs the admin role"

AUTO_APPROVE = "auto-approve"
SYSTEM_ACTOR = "system"
# Key of the built-in HTTPS server: fast to generate and accepted by every TLS client.
SERVICE_TLS_KEY_ALGORITHM = KeyAlgorithm.EC_P256


@dataclass(frozen=True)
class PublicationUrls:
    """URLs written in the certificates a CA issues (only with a public base URL)."""

    ca_issuers_url: str | None = None
    crl_url: str | None = None
    ocsp_url: str | None = None


def publication_urls(authority: Authority) -> PublicationUrls:
    base = authority.public_base_url
    if base is None:
        return PublicationUrls()
    return PublicationUrls(
        ca_issuers_url=ca_certificate_url(base, authority.name),
        crl_url=crl_url(base, authority.name) if authority.crl_enabled else None,
        ocsp_url=ocsp_url(base) if authority.ocsp_enabled else None,
    )


@dataclass(frozen=True)
class HeldKey:
    """A key generated here for the certificate being issued, stored with it."""

    stored: StoredKey
    algorithm: KeyAlgorithm
    purpose: KeyPurpose


def server_key_algorithm(parsed: ParsedCsr, spec: ProfileSpec) -> KeyAlgorithm:
    """Algorithm of a key generated for the client: the CSR's if allowed, else the first allowed."""
    if parsed.key_algorithm in spec.allowed_key_algorithms:
        return parsed.key_algorithm
    return spec.allowed_key_algorithms[0]


@dataclass(frozen=True)
class ChildCa:
    """What a child CA says about itself when it enrols."""

    name: str
    public_base_url: str | None


@dataclass(frozen=True)
class PreparedRequest:
    profile: Profile
    spec: ProfileSpec
    parsed: ParsedCsr
    subject_dn: str


def child_of(request: CertificateRequest) -> ChildCa | None:
    """The child CA behind a federation request, None for any other request."""
    federation = request.metadata.get("federation")
    if federation is None:
        return None
    return ChildCa(name=federation["name"], public_base_url=federation["public_base_url"])


def _constraints_of(request: CertificateRequest) -> SubCaConstraints:
    federation = request.metadata["federation"]
    return SubCaConstraints(
        path_length=federation["path_length"],
        validity_days=federation["validity_days"],
        auto_approve=federation["auto_approve"],
    )


async def min_validity() -> timedelta:
    """issuance.min_validity_hours, read at each issuance (hot)."""
    hours = (await SettingsService().effective()).issuance.min_validity_hours
    return timedelta(hours=hours)


class IssuanceService:
    """submit -> (auto_approve | approve) -> _issue; reject. ``_issue`` is the single path."""

    def __init__(self, keystore: KeyStore | None = None) -> None:
        """``keystore`` is only needed by operations that sign (B32)."""
        self._key_store = keystore
        self._authorities = AuthorityService(keystore)

    @property
    def _keystore(self) -> KeyStore:
        if self._key_store is None:
            raise MissingPassphrase(KEY_OPERATIONS_REQUIREMENT)
        return self._key_store

    # --- queries --------------------------------------------------------------------------

    async def get(self, request_id: UUID) -> CertificateRequest:
        return await CertificateRequest.get(id=request_id).prefetch_related("profile", "invitation")

    async def list(self, status: RequestStatus | None = None) -> list[CertificateRequest]:
        query = CertificateRequest.all().prefetch_related("profile", "invitation")
        if status is not None:
            query = query.filter(status=status)
        return await query

    # --- workflow -------------------------------------------------------------------------

    async def submit(
        self,
        *,
        csr: bytes | str,
        profile_name: str,
        validity_days: int | None,
        actor: str,
        channel: Channel = Channel.API,
        metadata: dict[str, Any] | None = None,
        server_keygen: bool = False,
        sealed_csr: bool = False,
        on_recorded: Callable[[CertificateRequest], Awaitable[None]] | None = None,
        force_manual: bool = False,
        allow_ca: bool = True,
    ) -> CertificateRequest:
        """Record a request; issue it at once when the profile auto-approves.

        ``metadata``: stored with the request (e.g. what an EST client asked, to find it again).
        ``server_keygen``: the key is generated here at issuance (EST serverkeygen): the CSR only
        gives the subject and the SANs; its algorithm is kept if the profile allows it, otherwise
        the first one the profile allows. The key is stored encrypted with the certificate.
        ``sealed_csr``: the CSR is stored sealed by the key store (SCEP: it carries the challenge in
        clear), with its SHA-256 in the metadata. ``on_recorded`` runs in the transaction that
        records the request (consumes a SCEP challenge; raising cancels everything).
        ``force_manual``: the request waits for a decision even if the profile auto-approves
        (``acme.manual_approval``, ADR-0020).
        ``allow_ca``: false for a caller that may not ask for a CA certificate (admin API token
        below the admin role, ADR-0022): a sub_ca request is then refused (403).

        The request is checked against the profile and the active CA before being stored: a
        request that could never be issued is refused (422) instead of waiting for a decision.
        """
        if not allow_ca and profile_name == SUB_CA_PROFILE:
            raise Forbidden(CA_ROLE_REQUIRED)
        prepared = await self._prepare(
            csr=csr,
            profile_name=profile_name,
            validity_days=validity_days,
            actor=actor,
            channel=channel,
            server_keygen=server_keygen,
        )
        extra = dict(metadata or {})
        if server_keygen:
            extra["server_keygen"] = {"algorithm": prepared.parsed.key_algorithm.value}
        stored_csr: bytes | None = None
        if sealed_csr:
            der = prepared.parsed.csr.public_bytes(serialization.Encoding.DER)
            stored_csr = await self._keystore.seal(der)
            extra["csr_sealed"] = True
            extra["csr_sha256"] = hashlib.sha256(der).hexdigest()
        if force_manual and prepared.spec.auto_approve:
            extra["manual_approval"] = True
        async with in_transaction():
            request = await self._record(
                prepared,
                validity_days=validity_days,
                actor=actor,
                channel=channel,
                extra=extra,
                csr_der=stored_csr,
            )
            if on_recorded is not None:
                await on_recorded(request)
        if prepared.spec.auto_approve and not force_manual:
            return await self._issue(
                request, parsed=prepared.parsed, actor=actor, decided_by=AUTO_APPROVE
            )
        return await self.get(request.id)

    async def submit_child(
        self,
        *,
        csr: bytes | str,
        child: ChildCa,
        constraints: SubCaConstraints,
        actor: str,
        on_recorded: Callable[[CertificateRequest], Awaitable[None]],
    ) -> CertificateRequest:
        """Enrolment of a child CA (federation): a ``sub_ca`` request under an invitation.

        ``on_recorded`` runs in the transaction that records the request: it consumes the
        invitation, and cancels everything by raising. A refused CSR consumes nothing.
        """
        prepared = await self._prepare(
            csr=csr,
            profile_name=SUB_CA_PROFILE,
            validity_days=constraints.validity_days,
            actor=actor,
            channel=Channel.FEDERATION,
            constraints=constraints,
            child=child,
        )
        async with in_transaction():
            request = await self._record(
                prepared,
                validity_days=constraints.validity_days,
                actor=actor,
                channel=Channel.FEDERATION,
                federation={**asdict(child), **asdict(constraints)},
            )
            await on_recorded(request)
        if constraints.auto_approve:
            return await self._issue(
                request, parsed=prepared.parsed, actor=actor, decided_by=AUTO_APPROVE
            )
        return await self.get(request.id)

    async def _prepare(
        self,
        *,
        csr: bytes | str,
        profile_name: str,
        validity_days: int | None,
        actor: str,
        channel: Channel,
        constraints: SubCaConstraints | None = None,
        child: ChildCa | None = None,
        server_keygen: bool = False,
    ) -> PreparedRequest:
        """Check a request without a key and without storing it; a refusal is audited (B35)."""
        parsed: ParsedCsr | None = None
        try:
            profile = await Profile.get_or_none(name=profile_name)
            if profile is None:
                raise Unprocessable(f"unknown profile {profile_name!r}")
            spec = spec_of(profile)
            if spec.internal:
                raise Unprocessable(
                    f"profile {profile_name!r} is internal: the CA issues it for its own server "
                    "only"
                )
            if profile.name in await ProfileService.disabled():
                raise Unprocessable(f"profile {profile_name!r} is disabled on this CA")
            if constraints is not None:
                spec = constrain_sub_ca(spec, constraints)
            if child is not None:
                await self._check_child_name(child.name)
            authority = await self._authorities.get_issuing()
            parsed = parse_csr(csr)
            if profile.name == SUB_CA_PROFILE:
                await self._check_ca_key(parsed)
            if server_keygen:  # the key will be generated with this algorithm
                parsed = replace(parsed, key_algorithm=server_key_algorithm(parsed, spec))
            now = datetime.now(UTC)
            issuer_cert = await self._issuer_certificate(authority, now)
            plan = plan_issuance(
                parsed,
                spec,
                issuer_cert,
                validity_days=validity_days,
                now=now,
                min_validity=await min_validity(),
            )
        except H42Error as exc:
            await self._audit_refusal(
                exc, csr=csr, parsed=parsed, profile_name=profile_name, actor=actor, channel=channel
            )
            raise
        return PreparedRequest(profile, spec, parsed, rfc4514(plan.subject))

    async def _record(
        self,
        prepared: PreparedRequest,
        *,
        validity_days: int | None,
        actor: str,
        channel: Channel,
        federation: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        csr_der: bytes | None = None,
    ) -> CertificateRequest:
        """Store a checked request (inside the transaction of the caller)."""
        ignored = [*prepared.parsed.ignored_extensions]
        metadata: dict[str, Any] = {**(extra or {}), "ignored_extensions": ignored}
        if federation is not None:
            metadata["federation"] = federation
        request = await CertificateRequest.create(
            csr_der=csr_der or prepared.parsed.csr.public_bytes(serialization.Encoding.DER),
            profile=prepared.profile,
            requested_validity_days=validity_days,
            requester=actor,
            channel=channel,
            subject_dn=prepared.subject_dn,
            metadata=metadata,
        )
        await self._audit(
            actor,
            "request.submit",
            request,
            {
                "profile": prepared.profile.name,
                "subject_dn": request.subject_dn,
                "requested_validity_days": validity_days,
                "ignored_extensions": ignored,
            },
        )
        return request

    @staticmethod
    async def _check_child_name(name: str, *, approving: bool = False) -> None:
        """409 when the name belongs to a known CA or to another pending enrolment."""
        validate_authority_name(name)
        if await Authority.exists(name=name):
            raise Conflict(f"an authority named {name!r} already exists")
        if not approving:
            pending = await CertificateRequest.filter(
                channel=Channel.FEDERATION, status=RequestStatus.PENDING
            )
            if any(other.metadata["federation"]["name"] == name for other in pending):
                raise Conflict(f"an enrolment for a CA named {name!r} is already pending")

    @staticmethod
    async def _check_ca_key(parsed: ParsedCsr) -> None:
        """One key = one CA (B49, after B31): 409 when the key of a sub_ca CSR already belongs to
        a CA of this container (local, parent or child) or to another CA certificate it issued."""
        spki = spki_der(parsed.public_key)
        key = await PrivateKey.filter(purpose=KeyPurpose.CA, public_key_der=spki).first()
        if key is not None:
            owner = await Authority.filter(private_key_id=key.id).first()
            name = owner.name if owner is not None else "of this container"
            raise Conflict(f"this public key is already the key of the CA {name}: one key per CA")
        certified = (
            await Certificate.filter(public_key_der=spki)
            .filter(Q(authority_id__isnull=False) | Q(profile__name=SUB_CA_PROFILE))
            .first()
        )
        if certified is not None:
            owner = await Authority.filter(id=certified.authority_id).first()
            name = owner.name if owner is not None else certified.subject_dn
            raise Conflict(
                f"this public key is already certified for the CA {name}: one key per CA"
            )

    async def issue_service_certificate(
        self, names: Sequence[str], *, validity_days: int
    ) -> CertificateRequest:
        """Certificate of the built-in HTTPS server (ADR-0013): CN = first name, SANs = all."""
        return await self.issue_internal_certificate(
            SERVICE_TLS_PROFILE,
            key_algorithm=SERVICE_TLS_KEY_ALGORITHM,
            purpose=KeyPurpose.TLS,
            common_name=names[0],
            names=names,
            validity_days=validity_days,
        )

    async def issue_internal_certificate(
        self,
        profile_name: str,
        *,
        key_algorithm: KeyAlgorithm,
        purpose: KeyPurpose,
        common_name: str,
        names: Sequence[str],
        validity_days: int,
    ) -> CertificateRequest:
        """A certificate the CA issues for its own use: HTTPS server (ADR-0013), SCEP RA (ADR-0019).

        Internal, never exposed. A new key (with ``purpose``) and a CSR are made here, then the
        request follows the same path as any other: checked against the internal profile,
        recorded on the ``system`` channel, and issued by ``_issue``.
        """
        profile = await Profile.get(name=profile_name)
        spec = spec_of(profile)
        authority = await self._authorities.get_issuing()
        stored = await self._keystore.generate(key_algorithm)
        key = await self._keystore.load(stored.encrypted_key)
        csr_der = await asyncio.to_thread(build_csr, key, common_name, names)
        parsed = parse_csr(csr_der)
        now = datetime.now(UTC)
        issuer_cert = await self._issuer_certificate(authority, now)
        plan = plan_issuance(
            parsed,
            spec,
            issuer_cert,
            validity_days=validity_days,
            now=now,
            min_validity=await min_validity(),
        )
        async with in_transaction():
            request = await CertificateRequest.create(
                csr_der=csr_der,
                profile=profile,
                requested_validity_days=validity_days,
                requester=SYSTEM_ACTOR,
                channel=Channel.SYSTEM,
                subject_dn=rfc4514(plan.subject),
                metadata={"ignored_extensions": []},
            )
            await self._audit(
                SYSTEM_ACTOR,
                "request.submit",
                request,
                {
                    "profile": profile.name,
                    "subject_dn": request.subject_dn,
                    "requested_validity_days": validity_days,
                    "ignored_extensions": [],
                },
            )
        return await self._issue(
            request,
            parsed=parsed,
            actor=SYSTEM_ACTOR,
            decided_by=AUTO_APPROVE,
            held_key=HeldKey(stored, key_algorithm, purpose),
        )

    async def approve(
        self, request_id: UUID, *, actor: str, allow_ca: bool = True
    ) -> CertificateRequest:
        request = await self._pending(request_id)
        profile = await Profile.get(id=request.profile_id)
        if not allow_ca and profile.name == SUB_CA_PROFILE:
            raise Forbidden(CA_ROLE_REQUIRED)
        if profile.name in await ProfileService.disabled():
            raise Conflict(
                f"profile {profile.name!r} is disabled on this CA: the request can only be rejected"
            )
        child = child_of(request)
        if child is not None:  # refused before any change: the request can still be rejected
            await self._check_child_name(child.name, approving=True)
        parsed = parse_csr(await self.csr_of(request))
        if profile.name == SUB_CA_PROFILE:  # another CA may have got this key meanwhile
            await self._check_ca_key(parsed)
        await self._audit(actor, "request.approve", request, {})
        return await self._issue(request, parsed=parsed, actor=actor, decided_by=actor)

    async def reject(self, request_id: UUID, *, reason: str, actor: str) -> CertificateRequest:
        request = await self._pending(request_id)
        async with in_transaction():
            updated = await CertificateRequest.filter(
                id=request.id, status=RequestStatus.PENDING
            ).update(
                status=RequestStatus.REJECTED,
                rejection_reason=reason,
                decided_by=actor,
                decided_at=datetime.now(UTC),
            )
            if not updated:
                raise Conflict("the request has already been decided")
            await self._audit(actor, "request.reject", request, {"reason": reason})
        return await self.get(request.id)

    async def csr_of(self, request: CertificateRequest) -> bytes:
        """The DER CSR of a request, opened by the key store when it was stored sealed."""
        if request.metadata.get("csr_sealed"):
            return await self._keystore.open(request.csr_der)
        return request.csr_der

    # --- internals ------------------------------------------------------------------------

    async def _pending(self, request_id: UUID) -> CertificateRequest:
        request = await CertificateRequest.get(id=request_id)
        if request.status is not RequestStatus.PENDING:
            raise Conflict(f"the request has already been decided (status {request.status.value})")
        return request

    async def _issuer_certificate(self, authority: Authority, now: datetime) -> x509.Certificate:
        record = await self._authorities.certificate_of(authority)
        if record.not_after <= now:
            raise NoActiveAuthority("the certificate of the local CA has expired")
        return x509.load_der_x509_certificate(record.der)

    async def _issue(
        self,
        request: CertificateRequest,
        *,
        parsed: ParsedCsr,
        actor: str,
        decided_by: str,
        held_key: HeldKey | None = None,
    ) -> CertificateRequest:
        """The single issuance path for certificates signed by the CA.

        ``held_key``: key generated here for the certificate (built-in HTTPS server), stored in
        the same transaction as the certificate. A ``server_keygen`` request (EST) gets its key
        generated now, at issuance, and stored the same way.
        """
        profile = await Profile.get(id=request.profile_id)
        spec = spec_of(profile)
        child = child_of(request)
        if child is not None:
            spec = constrain_sub_ca(spec, _constraints_of(request))
        now = datetime.now(UTC)
        try:
            keygen = request.metadata.get("server_keygen")
            if keygen is not None and held_key is None:
                held_key, parsed = await self._server_key(parsed, KeyAlgorithm(keygen["algorithm"]))
            authority = await self._authorities.get_issuing()
            issuer_cert, issuer_key = await self._authorities.signing_material(authority, now=now)
            urls = publication_urls(authority)
            minimum = await min_validity()
            issued = await asyncio.to_thread(
                build_issued,
                parsed,
                spec,
                issuer_cert,
                issuer_key,
                validity_days=request.requested_validity_days,
                now=now,
                min_validity=minimum,
                ca_issuers_url=urls.ca_issuers_url,
                crl_url=urls.crl_url,
                ocsp_url=urls.ocsp_url,
            )
        except H42Error as exc:
            await self._fail(request, exc, actor=actor, decided_by=decided_by)
            raise

        fields = signed_fields(issued.certificate)
        metadata: dict[str, Any] = {
            **request.metadata,
            "validity_truncated": issued.validity_truncated,
        }
        truncation: dict[str, Any] = {}
        if issued.validity_truncated:
            requested = issued.requested_not_after.isoformat()
            metadata["requested_not_after"] = requested
            truncation = {"requested_not_after": requested}
            log.warning(
                "certificate %s (profile %s) ends on %s, with the CA certificate, instead of %s",
                fields["serial_hex"],
                profile.name,
                fields["not_after"].isoformat(),
                requested,
            )
        async with in_transaction():
            private_key: PrivateKey | None = None
            if held_key is not None:
                private_key = await PrivateKey.create(
                    algorithm=held_key.algorithm,
                    purpose=held_key.purpose,
                    encrypted_key=held_key.stored.encrypted_key,
                    public_key_der=held_key.stored.public_key_der,
                )
                await AuditLog.record(
                    actor=actor,
                    action="private_key.generate",
                    object_type="private_key",
                    object_id=private_key.id,
                    details={
                        "algorithm": private_key.algorithm.value,
                        "backend": private_key.backend.value,
                        "purpose": private_key.purpose.value,
                    },
                )
            child_authority: Authority | None = None
            if child is not None:
                basic = issued.certificate.extensions.get_extension_for_class(x509.BasicConstraints)
                child_authority = await Authority.create(
                    name=child.name,
                    kind=AuthorityKind.CHILD,
                    status=AuthorityStatus.ACTIVE,
                    parent=authority,
                    path_length=basic.value.path_length,
                    public_base_url=child.public_base_url,
                )
            certificate = await Certificate.create(
                issuer=authority,
                authority=child_authority,
                profile=profile,
                channel=request.channel,
                status=CertificateStatus.VALID,
                private_key=private_key,
                **fields,
            )
            # Conditional update: a concurrent decision on the same request loses here.
            updated = await CertificateRequest.filter(
                id=request.id, status=RequestStatus.PENDING
            ).update(
                status=RequestStatus.ISSUED,
                certificate_id=certificate.id,
                decided_by=decided_by,
                decided_at=now,
                metadata=metadata,
            )
            if not updated:
                raise Conflict("the request has already been decided")
            await self._audit(
                actor,
                "certificate.issue",
                request,
                {
                    "certificate_id": str(certificate.id),
                    "profile": profile.name,
                    "serial_hex": fields["serial_hex"],
                    "subject_dn": fields["subject_dn"],
                    "not_after": fields["not_after"].isoformat(),
                    "validity_truncated": issued.validity_truncated,
                    **truncation,
                    "decided_by": decided_by,
                    "channel": request.channel.value,
                    **(
                        {"insecure_skip_validation": True}
                        if (request.metadata or {}).get("insecure_skip_validation")
                        else {}
                    ),
                },
            )
        return await self.get(request.id)

    async def _server_key(
        self, parsed: ParsedCsr, algorithm: KeyAlgorithm
    ) -> tuple["HeldKey", ParsedCsr]:
        """A new key for a server_keygen request, and the CSR rebuilt with it."""
        stored = await self._keystore.generate(algorithm)
        key = await self._keystore.load(stored.encrypted_key)
        rebuilt = await asyncio.to_thread(rebuild_csr, parsed.csr, key)
        return HeldKey(stored, algorithm, KeyPurpose.SERVERKEYGEN), parse_csr(rebuilt)

    @staticmethod
    async def _audit_refusal(
        exc: H42Error,
        *,
        csr: bytes | str,
        parsed: ParsedCsr | None,
        profile_name: str,
        actor: str,
        channel: Channel,
    ) -> None:
        """Trace a request refused before being stored (B35): never the CSR itself."""
        if parsed is not None:
            data = parsed.csr.public_bytes(serialization.Encoding.DER)
        else:  # unreadable CSR: fingerprint of what was received
            data = csr.encode("utf-8", errors="replace") if isinstance(csr, str) else csr
        fingerprint = hashlib.sha256(data).hexdigest()
        await AuditLog.record(
            actor=actor,
            action="request.refuse",
            object_type="certificate_request",
            object_id=fingerprint,
            details={
                "profile": profile_name,
                "channel": channel.value,
                "reason": exc.detail,
                "csr_sha256": fingerprint,
                "csr_sha256_of": "der" if parsed is not None else "received",
                "subject_dn": rfc4514(parsed.csr.subject) if parsed is not None else None,
            },
        )

    async def _fail(
        self, request: CertificateRequest, exc: H42Error, *, actor: str, decided_by: str
    ) -> None:
        await CertificateRequest.filter(id=request.id, status=RequestStatus.PENDING).update(
            status=RequestStatus.FAILED,
            decided_by=decided_by,
            decided_at=datetime.now(UTC),
            metadata={**request.metadata, "failure": exc.detail},
        )
        await self._audit(actor, "request.fail", request, {"failure": exc.detail})

    @staticmethod
    async def _audit(
        actor: str, action: str, request: CertificateRequest, details: dict[str, Any]
    ) -> None:
        await AuditLog.record(
            actor=actor,
            action=action,
            object_type="certificate_request",
            object_id=request.id,
            details=details,
        )
