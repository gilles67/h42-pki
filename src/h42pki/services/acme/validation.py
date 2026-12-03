"""Validation of ACME challenges (RFC 8555 section 8: http-01, dns-01), in the background.

A challenge the client responded to is ``processing`` with ``next_attempt_at``; a worker claims
an attempt by a conditional update (``attempts``, a lease in ``next_attempt_at``), checks, then
stores ``valid`` or, after the last attempt, ``invalid``. Three attempts: at once, then 5 and 15
seconds later. A restart loses no validation: the ``acme_validation`` task of the launcher resumes
every ``processing`` challenge whose attempt is due (lease expired included).

Lab mode (``acme.insecure_skip_validation``, never in production): no check at all, the challenge
is ``valid`` and marked ``lab_validated`` (the issuance audit says so).
"""

import asyncio
import hashlib
import ipaddress
import logging
import socket
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from urllib.parse import urljoin, urlsplit
from uuid import UUID

import dns.asyncresolver
import dns.exception
import dns.nameserver
import dns.resolver
import httpx

from h42pki.core.acme.errors import AcmeError
from h42pki.core.acme.jws import b64url, key_authorization
from h42pki.core.client_ip import IPAddress, parse_address
from h42pki.core.hostnames import parse_networks
from h42pki.core.networks import ValidationPolicy
from h42pki.core.settings_schema import AcmeSettings, parse_resolver
from h42pki.models import (
    AcmeAuthorization,
    AcmeChallenge,
    AuditLog,
    AuthorizationStatus,
    ChallengeStatus,
    ChallengeType,
    IdentifierType,
)
from h42pki.services.acme.limits import record_failed_validation
from h42pki.services.acme.local_addresses import local_addresses
from h42pki.services.rate_limit import RateLimiter
from h42pki.services.settings import SettingsService

log = logging.getLogger(__name__)

RETRY_DELAYS_SECONDS = (5.0, 15.0)  # after the first and the second failed attempt
ATTEMPTS = len(RETRY_DELAYS_SECONDS) + 1
LEASE = timedelta(seconds=60)  # an attempt not finished by then is resumed
MAX_REDIRECTS = 10
MAX_BODY_BYTES = 8 * 1024
USER_AGENT = "h42pki-acme-validator"
REDIRECT_PORTS = (80, 443)


class ChallengeChecker(Protocol):
    """Checks a challenge; raises ``AcmeError`` (connection, incorrectResponse, dns…)."""

    async def http01(self, host: str, token: str, expected: str) -> None: ...

    async def dns01(self, domain: str, expected: str, resolvers: Sequence[str]) -> None: ...


def _host(identifier_type: IdentifierType, value: str) -> str:
    if identifier_type is IdentifierType.IP and ipaddress.ip_address(value).version == 6:
        return f"[{value}]"
    return value


class PolicyRefused(AcmeError):
    """The validation policy refuses the target: final, the challenge is not tried again."""


@dataclass(frozen=True)
class _Target:
    url: str  # the URL actually requested: the checked address, never a name
    host_header: str
    sni: str | None


def _literal(address: IPAddress) -> str:
    return f"[{address}]" if address.version == 6 else str(address)


class NetworkChecker:
    """http-01 and dns-01 over the network (ADR-0020), within the validation policy (ADR-0021).

    http-01: port 80, at most 10 redirections to ports 80 and 443. Each hop resolves its host
    once, keeps the addresses the policy allows, and connects to one of **those addresses**
    (``Host`` and TLS SNI keep the name): a second resolution, hence DNS rebinding, cannot happen.
    ``settings`` stand for ``acme.*`` in tests; ``allow_loopback`` too (tests only).
    """

    def __init__(
        self, *, settings: AcmeSettings | None = None, allow_loopback: bool = False
    ) -> None:
        self._settings = settings
        self._allow_loopback = allow_loopback

    async def _acme_settings(self) -> AcmeSettings:
        if self._settings is not None:
            return self._settings
        return (await SettingsService().effective()).acme

    def policy(self, settings: AcmeSettings) -> ValidationPolicy:
        return ValidationPolicy(
            allowed=tuple(parse_networks(settings.validation_allowed_networks)),
            denied=tuple(parse_networks(settings.validation_denied_networks)),
            own_addresses=local_addresses(),
            allow_loopback=self._allow_loopback,
        )

    async def http01(self, host: str, token: str, expected: str) -> None:
        settings = await self._acme_settings()
        policy = self.policy(settings)
        url = f"http://{host}/.well-known/acme-challenge/{token}"
        literal = parse_address(urlsplit(url).hostname or "")
        if literal is not None and not policy.allows(literal):
            raise PolicyRefused(
                "rejectedIdentifier", f"{host}: address not allowed by the validation policy"
            )
        total = settings.http01_timeout_seconds
        try:
            async with asyncio.timeout(total):
                body = await self._fetch(url, policy, settings)
        except TimeoutError:
            raise AcmeError("connection", f"no answer from {host} within {total} seconds") from None
        if body.rstrip() != expected:
            raise AcmeError("incorrectResponse", f"{host} did not answer the key authorization")

    async def dns01(self, domain: str, expected: str, resolvers: Sequence[str]) -> None:
        """TXT ``_acme-challenge.<domain>`` holds ``expected`` (RFC 8555 section 8.4)."""
        timeout = float((await self._acme_settings()).dns01_timeout_seconds)
        name = f"_acme-challenge.{domain}"
        resolver = dns.asyncresolver.Resolver(configure=not resolvers)
        if resolvers:
            resolver.nameservers = [
                dns.nameserver.Do53Nameserver(address, port)
                for address, port in map(parse_resolver, resolvers)
            ]
        try:
            answer = await resolver.resolve(name, "TXT", lifetime=timeout)
        except dns.resolver.NXDOMAIN:
            raise AcmeError("dns", f"no TXT record {name} (NXDOMAIN)") from None
        except dns.resolver.NoAnswer:
            raise AcmeError("dns", f"no TXT record {name}") from None
        except dns.exception.DNSException as exc:
            raise AcmeError("dns", f"cannot resolve {name}: {type(exc).__name__}") from None
        values = {b"".join(rdata.strings).decode("ascii", "replace") for rdata in answer}
        if expected not in values:
            raise AcmeError("incorrectResponse", f"no TXT record {name} with the expected digest")

    @staticmethod
    async def _addresses(hostname: str, port: int, policy: ValidationPolicy) -> list[IPAddress]:
        """The allowed addresses of ``hostname``, resolved once for this hop."""
        literal = parse_address(hostname)
        if literal is not None:
            candidates = [literal]
        else:
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(
                    hostname, port, type=socket.SOCK_STREAM
                )
            except OSError:
                raise AcmeError("dns", f"cannot resolve {hostname}") from None
            candidates = []
            for info in infos:
                address = parse_address(str(info[4][0]).split("%")[0])
                if address is not None and address not in candidates:
                    candidates.append(address)
        allowed = [address for address in candidates if policy.allows(address)]
        if not allowed:
            if literal is not None:  # a redirection to an address: not repeated to the client
                raise PolicyRefused(
                    "connection", "redirection to an address not allowed for validation"
                )
            raise PolicyRefused(
                "connection", f"{hostname} resolves to no address allowed for validation"
            )
        return allowed

    @staticmethod
    def _targets(url: str, addresses: list[IPAddress]) -> list[_Target]:
        parts = urlsplit(url)
        hostname = parts.hostname or ""
        default = 443 if parts.scheme == "https" else 80
        port = parts.port or default
        netloc_port = "" if port == default else f":{port}"
        name = f"[{hostname}]" if ":" in hostname else hostname
        sni = hostname if parse_address(hostname) is None and parts.scheme == "https" else None
        path = parts.path or "/"
        query = f"?{parts.query}" if parts.query else ""
        return [
            _Target(
                f"{parts.scheme}://{_literal(address)}{netloc_port}{path}{query}",
                f"{name}{netloc_port}",
                sni,
            )
            for address in addresses
        ]

    async def _fetch(self, url: str, policy: ValidationPolicy, settings: AcmeSettings) -> str:
        timeout = httpx.Timeout(
            float(settings.http01_timeout_seconds),
            connect=float(settings.http01_connect_timeout_seconds),
        )
        # verify=False: RFC 8555 section 8.3 (a redirection to https is not checked).
        async with httpx.AsyncClient(
            follow_redirects=False,
            verify=False,  # noqa: S501 - RFC 8555 section 8.3
            trust_env=False,
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            for _ in range(MAX_REDIRECTS + 1):
                parts = urlsplit(url)
                host = parts.hostname or "?"
                port = parts.port or (443 if parts.scheme == "https" else 80)
                addresses = await self._addresses(host, port, policy)
                location, body = await self._get(client, url, self._targets(url, addresses))
                if location is None:
                    return body
                url = _redirect(url, location)
        raise AcmeError("connection", f"more than {MAX_REDIRECTS} redirections")

    @staticmethod
    async def _get(
        client: httpx.AsyncClient, url: str, targets: list[_Target]
    ) -> tuple[str | None, str]:
        """(Location, "") for a redirection, else (None, body); the next address if one
        cannot be connected to."""
        host = urlsplit(url).hostname or "?"
        for index, target in enumerate(targets):
            extensions = {"sni_hostname": target.sni} if target.sni else {}
            try:
                async with client.stream(
                    "GET", target.url, headers={"Host": target.host_header}, extensions=extensions
                ) as response:
                    if response.is_redirect:
                        return response.headers.get("location", ""), ""
                    if response.status_code != 200:
                        raise AcmeError(
                            "unauthorized", f"{host} answered HTTP {response.status_code}"
                        )
                    data = b""
                    async for chunk in response.aiter_bytes():
                        data += chunk
                        if len(data) > MAX_BODY_BYTES:
                            raise AcmeError("incorrectResponse", f"{host} answered too much")
                    return None, data.decode("utf-8", errors="replace")
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if index + 1 < len(targets):
                    continue
                raise AcmeError(
                    "connection", f"cannot fetch the challenge from {host}: {type(exc).__name__}"
                ) from None
            except httpx.HTTPError as exc:
                raise AcmeError(
                    "connection", f"cannot fetch the challenge from {host}: {type(exc).__name__}"
                ) from None
        raise AcmeError("connection", f"cannot fetch the challenge from {host}")  # pragma: no cover


def _redirect(current: str, location: str) -> str:
    target = urljoin(current, location)
    parts = urlsplit(target)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.scheme not in ("http", "https") or port not in REDIRECT_PORTS or not parts.hostname:
        raise AcmeError(
            "connection", "redirection refused: only http and https on ports 80 and 443"
        )
    return target


class AcmeValidation:
    """The validations of this process (one per application, ``app.state.acme_validation``)."""

    def __init__(
        self, checker: ChallengeChecker | None = None, *, limiter: RateLimiter | None = None
    ) -> None:
        self.checker: ChallengeChecker = checker or NetworkChecker()
        self._running: dict[UUID, asyncio.Task[None]] = {}
        # Failed validations per account (ADR-0021); None: not counted (tests).
        self._limiter = limiter
        # Validations checking at once, bounded by acme.max_concurrent_validations (hot).
        self._active = 0
        self._slots = asyncio.Condition()

    @property
    def active(self) -> int:
        """Validations checking right now."""
        return self._active

    @asynccontextmanager
    async def _slot(self) -> AsyncIterator[None]:
        """Wait for a free validation slot; the capacity is read again at each wait."""
        async with self._slots:
            while True:
                capacity = (await SettingsService().effective()).acme.max_concurrent_validations
                if self._active < capacity:
                    break
                try:  # woken by a release, or checks the capacity again after a while
                    await asyncio.wait_for(self._slots.wait(), timeout=5.0)
                except TimeoutError:
                    pass
            self._active += 1
        try:
            yield
        finally:
            async with self._slots:
                self._active -= 1
                self._slots.notify_all()

    async def start(self, challenge_id: UUID) -> None:
        if challenge_id in self._running:
            return
        task = asyncio.create_task(self._run(challenge_id), name=f"acme-validation-{challenge_id}")
        self._running[challenge_id] = task
        task.add_done_callback(lambda _: self._running.pop(challenge_id, None))

    async def drain(self) -> None:
        """Wait for the running validations (tests, shutdown)."""
        while self._running:
            await asyncio.gather(*self._running.values(), return_exceptions=True)

    async def resume(self) -> int:
        """Start the due validations (at start-up and periodically): the number started."""
        due = await AcmeChallenge.filter(
            status=ChallengeStatus.PROCESSING, next_attempt_at__lte=datetime.now(UTC)
        ).values_list("id", flat=True)
        started = 0
        for challenge_id in due:
            if challenge_id not in self._running:
                await self.start(challenge_id)  # type: ignore[arg-type]
                started += 1
        return started

    async def _run(self, challenge_id: UUID) -> None:
        try:
            while await self._attempt(challenge_id):
                pass
        except Exception:  # pragma: no cover - logged, resumed by the task after the lease
            log.exception("ACME validation of challenge %s failed unexpectedly", challenge_id)

    async def _attempt(self, challenge_id: UUID) -> bool:
        """One attempt when due; True when another one follows."""
        challenge = await AcmeChallenge.get_or_none(id=challenge_id).prefetch_related(
            "authorization__order__account"
        )
        if challenge is None or challenge.status is not ChallengeStatus.PROCESSING:
            return False
        now = datetime.now(UTC)
        due = challenge.next_attempt_at or now
        if due > now:
            await asyncio.sleep((due - now).total_seconds())
            return True
        async with self._slot():
            return await self._attempt_now(challenge)

    async def _attempt_now(self, challenge: AcmeChallenge) -> bool:
        """The attempt itself, inside a validation slot; True when another one follows."""
        now = datetime.now(UTC)
        attempt = challenge.attempts + 1
        claimed = await AcmeChallenge.filter(
            id=challenge.id, status=ChallengeStatus.PROCESSING, attempts=challenge.attempts
        ).update(attempts=attempt, next_attempt_at=now + LEASE)
        if not claimed:
            return False  # another worker has it
        authorization = challenge.authorization
        lab = (await SettingsService().effective()).acme.insecure_skip_validation
        try:
            if lab:
                log.warning(
                    "ACME lab mode: challenge %s for %s declared valid without any check",
                    challenge.id,
                    authorization.identifier_value,
                )
            else:
                await self._check(challenge)
        except AcmeError as exc:
            if attempt < ATTEMPTS and not isinstance(exc, PolicyRefused):
                await AcmeChallenge.filter(id=challenge.id, attempts=attempt).update(
                    next_attempt_at=datetime.now(UTC)
                    + timedelta(seconds=RETRY_DELAYS_SECONDS[attempt - 1]),
                    error=exc.document(),
                )
                log.info(
                    "ACME challenge %s for %s: attempt %d failed (%s)",
                    challenge.id, authorization.identifier_value, attempt, exc.detail,
                )  # fmt: skip
                return True
            await self._finish(challenge, valid=False, error=exc.document(), lab=False)
            return False
        await self._finish(challenge, valid=True, error=None, lab=lab)
        return False

    async def _check(self, challenge: AcmeChallenge) -> None:
        authorization = challenge.authorization
        account = authorization.order.account
        expected = key_authorization(challenge.token, account.jwk)
        if challenge.type is ChallengeType.HTTP_01:
            host = _host(authorization.identifier_type, authorization.identifier_value)
            await self.checker.http01(host, challenge.token, expected)
            return
        if challenge.type is ChallengeType.DNS_01:
            digest = b64url(hashlib.sha256(expected.encode("ascii")).digest())
            resolvers = (await SettingsService().effective()).acme.dns_resolvers
            await self.checker.dns01(authorization.identifier_value, digest, resolvers)
            return
        raise AcmeError("malformed", f"challenge type {challenge.type.value} is not supported")

    async def _finish(
        self,
        challenge: AcmeChallenge,
        *,
        valid: bool,
        error: dict[str, object] | None,
        lab: bool,
    ) -> None:
        authorization = challenge.authorization
        now = datetime.now(UTC)
        if not valid and self._limiter is not None:
            settings = (await SettingsService().effective()).acme
            record_failed_validation(self._limiter, settings, authorization.order.account_id)
        status = ChallengeStatus.VALID if valid else ChallengeStatus.INVALID
        await AcmeChallenge.filter(id=challenge.id, status=ChallengeStatus.PROCESSING).update(
            status=status,
            validated_at=now if valid else None,
            error=None if valid else error,
            next_attempt_at=None,
            lab_validated=lab,
        )
        await AcmeAuthorization.filter(
            id=authorization.id, status=AuthorizationStatus.PENDING
        ).update(status=AuthorizationStatus.VALID if valid else AuthorizationStatus.INVALID)
        await AuditLog.record(
            actor="system",
            action="acme.challenge.validate",
            object_type="acme_challenge",
            object_id=challenge.id,
            details={
                "type": challenge.type.value,
                "identifier": authorization.identifier_value,
                "status": status.value,
                "insecure_skip_validation": lab,
                **({"error": error.get("detail")} if error else {}),
            },
        )
        log.info(
            "ACME challenge %s (%s) for %s: %s",
            challenge.id, challenge.type.value, authorization.identifier_value, status.value,
        )  # fmt: skip
