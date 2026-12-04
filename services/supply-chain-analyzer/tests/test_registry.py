import asyncio

import pytest
from pydantic import ValidationError

from supply_chain_analyzer.oci_manifest import resolve_manifest
from supply_chain_analyzer.registry import (
    AuthorizedReference,
    ManifestContent,
    RegistryError,
    RegistryGrant,
    RegistryImageRequest,
    authorize_reference,
)

DIGEST = "sha256:" + "a" * 64
GRANTS = (
    RegistryGrant(project_id="one", registry="registry.example:5000", repository_prefix="team/app"),
    RegistryGrant(
        project_id="two", registry="registry.example:5000", repository_prefix="team/other"
    ),
)


class RecordingFetcher:
    def __init__(self) -> None:
        self.calls = 0

    async def read_manifest(
        self, target: AuthorizedReference, digest: str, *, max_bytes: int
    ) -> ManifestContent:
        self.calls += 1
        raise AssertionError("unexpected_fetch")


@pytest.mark.parametrize("repository", ["team/app", "team/app/service"])
def test_authorized_segment_prefix_uses_tls(repository: str) -> None:
    target = authorize_reference("one", f"registry.example:5000/{repository}@{DIGEST}", GRANTS)
    assert target.registry_url == "https://registry.example:5000"
    assert (target.repository, target.digest) == (repository, DIGEST)


@pytest.mark.parametrize(
    ("project", "reference", "code"),
    [
        ("two", f"registry.example:5000/team/app@{DIGEST}", "reference_denied"),
        ("one", f"registry.example:5000/team/other@{DIGEST}", "reference_denied"),
        ("one", f"registry.example:5000/team/application@{DIGEST}", "reference_denied"),
        ("one", f"registry.example/team/app@{DIGEST}", "reference_denied"),
        ("one", f"untrusted.example/team/app@{DIGEST}", "reference_denied"),
        ("one", "registry.example:5000/team/app:latest", "invalid_reference"),
        ("one", f"registry.example:5000/team/app:latest@{DIGEST}", "invalid_reference"),
        ("one", f"http://registry.example:5000/team/app@{DIGEST}", "invalid_reference"),
        ("one", f"docker-archive:/tmp/image@{DIGEST}", "invalid_reference"),
        ("one", f"docker://registry.example:5000/team/app@{DIGEST}", "invalid_reference"),
        ("one", f"team/app@{DIGEST}", "invalid_reference"),
        ("one", f"alpine@{DIGEST}", "invalid_reference"),
        ("one", f"registry.example:5000/team/app/../other@{DIGEST}", "invalid_reference"),
        ("one", f"registry.example:5000/team/app%2fother@{DIGEST}", "invalid_reference"),
        ("one", f"https://secret@registry.example:5000/team/app@{DIGEST}", "invalid_reference"),
        ("one", "registry.example:5000/team/app@sha256:abc", "invalid_reference"),
    ],
)
def test_denial_precedes_network(project: str, reference: str, code: str) -> None:
    fetcher = RecordingFetcher()
    with pytest.raises(RegistryError) as error:
        authorize_reference(project, reference, GRANTS)
    with pytest.raises((RegistryError, ValidationError), match=code):
        request = RegistryImageRequest(project_id=project, reference=reference)
        asyncio.run(resolve_manifest(request, GRANTS, fetcher))
    assert str(error.value) == code
    assert error.value.__context__ is None
    assert fetcher.calls == 0


def test_grant_rejects_wildcards_and_credentials() -> None:
    with pytest.raises(ValidationError):
        RegistryGrant(project_id="one", registry="*.example", repository_prefix="team")
    with pytest.raises(ValidationError):
        RegistryGrant.model_validate(GRANTS[0].model_dump() | {"credentials": "unexpected"})


def test_digest_reference_survives_request_serialization() -> None:
    request = RegistryImageRequest(
        project_id="one", reference=f"https://registry.example:5000/team/app@{DIGEST}"
    )
    assert RegistryImageRequest.model_validate_json(request.model_dump_json()) == request
