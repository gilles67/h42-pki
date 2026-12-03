"""Admin API ``/api/v1``: bearer token and role on every route (ADR-0022)."""

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response, status

from h42pki.api.admin.auth import (
    READ,
    AdminActor,
    OperatorActor,
    OperatorCaller,
    may_handle_ca,
)
from h42pki.api.admin.deps import (
    AuthorityServiceDep,
    CertificateServiceDep,
    CrlServiceDep,
    IssuanceServiceDep,
    KeyServiceDep,
    ProfileServiceDep,
    RevocationServiceDep,
    SettingsServiceDep,
)
from h42pki.api.admin.schemas import (
    AuthorityOut,
    CertificateList,
    CertificateOut,
    CertificateRevoke,
    ConfigOut,
    CrlOut,
    LockedCredentialOut,
    PrivateKeyCreate,
    PrivateKeyOut,
    ProfileOut,
    RateLimitEntryOut,
    RateLimitsOut,
    RequestCreate,
    RequestOut,
    RequestReject,
    SettingOut,
    certificate_pem,
)
from h42pki.api.problems import PROBLEM_RESPONSES
from h42pki.core.publication import crl_url
from h42pki.errors import NotFound
from h42pki.models import CertificateStatus, Channel, RequestStatus
from h42pki.services.certificates import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE
from h42pki.services.credentials import locked_credentials
from h42pki.services.rate_limit import RateLimiter
from h42pki.services.scep_ra import ScepRaManager

PEM_MEDIA_TYPE = "application/x-pem-file"
DER_CERT_MEDIA_TYPE = "application/pkix-cert"

router = APIRouter(prefix="/api/v1", tags=["admin"], responses=PROBLEM_RESPONSES)


# --- private keys ---------------------------------------------------------------------------


@router.post("/private-keys", status_code=status.HTTP_201_CREATED)
async def create_private_key(
    body: PrivateKeyCreate, actor: AdminActor, keys: KeyServiceDep
) -> PrivateKeyOut:
    return PrivateKeyOut.from_model(await keys.generate(body.algorithm, actor=actor))


@router.get("/private-keys/{private_key_id}", dependencies=[READ])
async def get_private_key(private_key_id: UUID, keys: KeyServiceDep) -> PrivateKeyOut:
    return PrivateKeyOut.from_model(await keys.get(private_key_id))


@router.delete("/private-keys/{private_key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_private_key(
    private_key_id: UUID, actor: AdminActor, keys: KeyServiceDep
) -> Response:
    await keys.delete(private_key_id, actor=actor)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- certificates ---------------------------------------------------------------------------


@router.get("/certificates", dependencies=[READ])
async def list_certificates(
    certificates: CertificateServiceDep,
    status: Annotated[CertificateStatus | None, Query()] = None,
    profile: Annotated[str | None, Query(max_length=64)] = None,
    channel: Annotated[Channel | None, Query()] = None,
    q: Annotated[
        str | None, Query(max_length=256, description="Substring of the subject DN, any case.")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CertificateList:
    """Certificates, newest first."""
    now = datetime.now(UTC)
    page = await certificates.search(
        status=status, profile=profile, channel=channel, q=q, limit=limit, offset=offset, now=now
    )
    return CertificateList(
        items=[CertificateOut.from_model(cert, now=now) for cert in page.items],
        total=page.total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/certificates/{certificate_id}/chain.pem",
    dependencies=[READ],
    response_class=Response,
    responses={200: {"content": {PEM_MEDIA_TYPE: {}}}},
)
async def download_certificate_chain(
    certificate_id: UUID, certificates: CertificateServiceDep
) -> Response:
    """The certificate followed by its issuers up to the root, ready to deploy on a server."""
    chain = await certificates.chain(await certificates.get(certificate_id))
    body = b"".join(certificate_pem(cert.der) for cert in chain)
    return Response(content=body, media_type=PEM_MEDIA_TYPE)


async def _der(certificates: CertificateServiceDep, certificate_id: UUID) -> bytes:
    return (await certificates.get(certificate_id)).der


# The download routes are declared before /certificates/{certificate_id}.


@router.get(
    "/certificates/{certificate_id}.pem",
    dependencies=[READ],
    response_class=Response,
    responses={200: {"content": {PEM_MEDIA_TYPE: {}}}},
)
async def download_certificate_pem(
    certificate_id: UUID, certificates: CertificateServiceDep
) -> Response:
    der = await _der(certificates, certificate_id)
    return Response(content=certificate_pem(der), media_type=PEM_MEDIA_TYPE)


@router.get(
    "/certificates/{certificate_id}.crt",
    dependencies=[READ],
    response_class=Response,
    responses={200: {"content": {DER_CERT_MEDIA_TYPE: {}}}},
)
async def download_certificate_der(
    certificate_id: UUID, certificates: CertificateServiceDep
) -> Response:
    der = await _der(certificates, certificate_id)
    return Response(content=der, media_type=DER_CERT_MEDIA_TYPE)


@router.get("/certificates/{certificate_id}", dependencies=[READ])
async def get_certificate(
    certificate_id: UUID, certificates: CertificateServiceDep
) -> CertificateOut:
    return CertificateOut.from_model(await certificates.get(certificate_id))


@router.delete("/certificates/{certificate_id}/private-key", status_code=status.HTTP_204_NO_CONTENT)
async def delete_stored_private_key(
    certificate_id: UUID, actor: OperatorActor, certificates: CertificateServiceDep
) -> Response:
    """Delete the copy of a key generated by EST serverkeygen; never returns it."""
    await certificates.delete_stored_key(certificate_id, actor=actor)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/certificates/{certificate_id}/revoke")
async def revoke_certificate(
    certificate_id: UUID,
    body: CertificateRevoke,
    caller: OperatorCaller,
    revocation: RevocationServiceDep,
) -> CertificateOut:
    """Revoke for good (no suspension); the CRL is generated again at once when enabled."""
    certificate = await revocation.revoke(
        certificate_id,
        reason=body.reason.value,
        invalidity_date=body.invalidity_date,
        actor=caller.actor,
        allow_ca=may_handle_ca(caller),
    )
    return CertificateOut.from_model(certificate)


# --- CRL ------------------------------------------------------------------------------------


@router.get("/crl", dependencies=[READ])
async def get_crl(authorities: AuthorityServiceDep, crls: CrlServiceDep) -> CrlOut:
    """Current CRL of the local CA (metadata; the CRL itself is at /crl/{name}.crl)."""
    authority = await authorities.get_local()
    crl = await crls.local(authority)
    return CrlOut(
        authority=authority.name,
        crl_number=crl.crl_number,
        this_update=crl.this_update,
        next_update=crl.next_update,
        entries=crl.entries,
        url=crl_url(authority.public_base_url, authority.name)
        if authority.public_base_url is not None
        else None,
    )


# --- authority ------------------------------------------------------------------------------


@router.get("/authority", dependencies=[READ])
async def get_authority(authorities: AuthorityServiceDep) -> AuthorityOut:
    """The local CA, created by `h42pki authority init`."""
    authority = await authorities.find_local()
    if authority is None:
        raise NotFound("no local certificate authority: run `h42pki authority init` first")
    return AuthorityOut.from_model(
        authority, await authorities.certificate_of(authority), await ScepRaManager().current()
    )


# --- configuration (read-only: written by the CLI, ADR-0011) --------------------------------


@router.get("/config", dependencies=[READ])
async def get_config(settings: SettingsServiceDep) -> ConfigOut:
    """Effective runtime settings, with their default, origin and application level."""
    return ConfigOut(items=[SettingOut.from_view(view) for view in await settings.describe()])


# --- profiles (read-only, ADR-0009) ---------------------------------------------------------


@router.get("/profiles", dependencies=[READ])
async def list_profiles(profiles: ProfileServiceDep) -> list[ProfileOut]:
    disabled = await profiles.disabled()
    return [ProfileOut.from_model(profile, disabled=disabled) for profile in await profiles.list()]


@router.get("/profiles/{name}", dependencies=[READ])
async def get_profile(name: str, profiles: ProfileServiceDep) -> ProfileOut:
    return ProfileOut.from_model(await profiles.get(name), disabled=await profiles.disabled())


# --- certificate requests -------------------------------------------------------------------


@router.post("/requests", status_code=status.HTTP_201_CREATED)
async def submit_request(
    body: RequestCreate, caller: OperatorCaller, issuance: IssuanceServiceDep
) -> RequestOut:
    """Submit a CSR. Issued at once if the profile auto-approves, otherwise left pending."""
    request = await issuance.submit(
        csr=body.csr_pem,
        profile_name=body.profile,
        validity_days=body.validity_days,
        actor=caller.actor,
        allow_ca=may_handle_ca(caller),
    )
    return RequestOut.from_model(request)


@router.get("/requests", dependencies=[READ])
async def list_requests(
    issuance: IssuanceServiceDep, status: RequestStatus | None = None
) -> list[RequestOut]:
    return [RequestOut.from_model(request) for request in await issuance.list(status)]


@router.get("/requests/{request_id}", dependencies=[READ])
async def get_request(request_id: UUID, issuance: IssuanceServiceDep) -> RequestOut:
    return RequestOut.from_model(await issuance.get(request_id))


@router.post("/requests/{request_id}/approve")
async def approve_request(
    request_id: UUID, caller: OperatorCaller, issuance: IssuanceServiceDep
) -> RequestOut:
    return RequestOut.from_model(
        await issuance.approve(request_id, actor=caller.actor, allow_ca=may_handle_ca(caller))
    )


@router.post("/requests/{request_id}/reject")
async def reject_request(
    request_id: UUID, body: RequestReject, actor: OperatorActor, issuance: IssuanceServiceDep
) -> RequestOut:
    return RequestOut.from_model(await issuance.reject(request_id, reason=body.reason, actor=actor))


# --- rate limits ------------------------------------------------------------------------------


@router.get("/rate-limits", dependencies=[READ])
async def get_rate_limits(request: Request) -> RateLimitsOut:
    """Active counters and lockouts (ADR-0021), for troubleshooting."""
    limiter: RateLimiter = request.app.state.rate_limiter
    locked = await locked_credentials(datetime.now(UTC))
    return RateLimitsOut(
        entries=[RateLimitEntryOut(**entry) for entry in limiter.snapshot()],
        locked_credentials=[
            LockedCredentialOut(
                kind=credential.kind.value,
                identifier=credential.identifier,
                failed_attempts=credential.failed_attempts,
                locked_until=credential.locked_until,
            )
            for credential in locked
            if credential.locked_until is not None
        ],
    )
