"""Registry authorization and the worker-side manifest reader contract."""

import re
from collections.abc import Collection
from ipaddress import IPv6Address
from typing import Annotated, Protocol, Self

from pydantic import AfterValidator, Field, ValidationError, model_validator

from supply_chain_analyzer.models import FailureCategory, _Model

Sha256 = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
ProjectId = Annotated[str, Field(min_length=1, max_length=256)]
PlatformToken = Annotated[str, Field(max_length=64, pattern=r"^[a-z0-9][a-z0-9_.-]*$")]
_SEGMENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
Repository = Annotated[str, Field(max_length=255, pattern=rf"^{_SEGMENT}(?:/{_SEGMENT})*$")]
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_AUTHORITY = re.compile(
    rf"(?P<host>{_LABEL}(?:\.{_LABEL})*|\[[a-f0-9:]+\])(?::(?P<port>[1-9][0-9]{{0,4}}))?"
)


def _registry(value: str) -> str:
    match = _AUTHORITY.fullmatch(value)
    if not match:
        raise ValueError("invalid_registry")
    host, port = match.groups()
    if host.startswith("["):
        IPv6Address(host[1:-1])
    elif len(host) > 253 or ("." not in host and not port and host != "localhost"):
        raise ValueError("explicit_registry_required")
    if port and int(port) > 65535:
        raise ValueError("invalid_registry_port")
    return value


Registry = Annotated[str, Field(max_length=260), AfterValidator(_registry)]


class Platform(_Model):
    os: PlatformToken
    architecture: PlatformToken
    variant: PlatformToken | None = None


class RegistryGrant(_Model):
    project_id: ProjectId
    registry: Registry
    repository_prefix: Repository


class AuthorizedReference(_Model):
    project_id: ProjectId
    registry: Registry
    repository: Repository
    digest: Sha256

    @property
    def registry_url(self) -> str:
        return f"https://{self.registry}"


class RegistryError(ValueError):
    """Policy or transport failure containing only a stable application code."""


def _parse_reference(project_id: str, reference: str) -> AuthorizedReference:
    if len(reference) > 1024:
        raise RegistryError("invalid_reference")
    authority, _, path = reference.removeprefix("https://").partition("/")
    repository, _, digest = path.partition("@")
    try:
        return AuthorizedReference(
            project_id=project_id, registry=authority, repository=repository, digest=digest
        )
    except ValidationError:
        # A Pydantic error retains its input, which may contain userinfo.
        pass
    raise RegistryError("invalid_reference")


class RegistryImageRequest(_Model):
    project_id: ProjectId
    reference: str = Field(min_length=1, max_length=1024, repr=False)
    platform: Platform | None = None

    @model_validator(mode="after")
    def validate_reference(self) -> Self:
        _parse_reference(self.project_id, self.reference)
        return self


def authorize_reference(
    project_id: str, reference: str, grants: Collection[RegistryGrant]
) -> AuthorizedReference:
    target = _parse_reference(project_id, reference)
    for grant in grants:
        if (
            grant.project_id == project_id
            and grant.registry == target.registry
            and (
                target.repository == grant.repository_prefix
                or target.repository.startswith(grant.repository_prefix + "/")
            )
        ):
            return target
    raise RegistryError("reference_denied")


class ManifestContent(_Model):
    raw: bytes = Field(repr=False, exclude=True)
    media_type: str | None = None


class ImageFetchError(Exception):
    def __init__(self, code: str, category: FailureCategory = "permanent") -> None:
        super().__init__(code)
        self.code = code
        self.category = category


class ImageFetcher(Protocol):
    async def read_manifest(
        self, target: AuthorizedReference, digest: Sha256, *, max_bytes: int
    ) -> ManifestContent:
        """Read from target.registry_url and its authorized repository by digest.

        The adapter verifies TLS, limits bytes while streaming, enforces a timeout and
        uses worker credentials scoped to this registry. It must not follow redirects
        to untrusted origins or forward credentials to them. Raise OSError on I/O failure.
        """
        ...


class ImageDescriptor(_Model):
    media_type: str
    digest: Sha256
    size: int = Field(ge=0)


class ImageManifest(_Model):
    media_type: str
    config: ImageDescriptor
    layers: tuple[ImageDescriptor, ...]


class ResolvedImage(_Model):
    reference: AuthorizedReference
    manifest_digest: Sha256
    platform: Platform | None
    manifest: ImageManifest
