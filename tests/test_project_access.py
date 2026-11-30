import json
import traceback
from hashlib import sha256

import pytest
from pydantic import ValidationError

from agenticsec.config import Settings
from agenticsec.services.project_access import (
    ProjectAccessError,
    ProjectUploadAuthorizer,
    ProjectUploadGrant,
)
from tests.fakes import DATABASE_DSN


def grant(project_id: str, token: str) -> ProjectUploadGrant:
    return ProjectUploadGrant(
        project_id=project_id, token_sha256=sha256(token.encode()).hexdigest()
    )


def test_settings_load_project_grants_and_authorize_matching_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = "fixture.abc_ABC-12~+/=="
    grants = (grant("alpha", sample), grant("beta", "fixture.beta"))
    monkeypatch.setenv(
        "AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS",
        json.dumps([item.model_dump() for item in grants]),
    )

    settings = Settings(database_dsn=DATABASE_DSN)

    assert settings.snapshot_upload_grants == grants
    assert (
        ProjectUploadAuthorizer(settings.snapshot_upload_grants).authorize("alpha", sample) is None
    )
    assert sample not in repr(settings)
    assert grants[0].token_sha256 not in repr(settings)


def test_valid_token_for_another_project_is_denied_without_diagnostic_details() -> None:
    sample = "fixture.alpha.private"
    alpha_grant = grant("alpha", sample)
    authorizer = ProjectUploadAuthorizer((alpha_grant, grant("beta", "fixture.beta")))

    with pytest.raises(ProjectAccessError, match=r"^project_access_denied$") as caught:
        authorizer.authorize("beta", sample)

    assert caught.value.code == "project_access_denied"
    rendered = "".join(traceback.format_exception(caught.value))
    assert sample not in rendered
    assert alpha_grant.token_sha256 not in rendered


@pytest.mark.parametrize("token", [None, "fixture.unknown"])
def test_missing_or_unknown_token_is_invalid(token: str | None) -> None:
    authorizer = ProjectUploadAuthorizer((grant("alpha", "fixture.alpha"),))

    with pytest.raises(ProjectAccessError, match=r"^invalid_token$") as caught:
        authorizer.authorize("alpha", token)

    assert caught.value.code == "invalid_token"
    if token:
        assert token not in repr(caught.value)


@pytest.mark.parametrize("token", ["", "fixture.alpha\n", "токен", "Bearer fixture", "fix=ture"])
def test_malformed_token_is_rejected_even_for_a_configured_digest(token: str) -> None:
    authorizer = ProjectUploadAuthorizer((grant("alpha", token),))

    with pytest.raises(ProjectAccessError, match=r"^invalid_token$"):
        authorizer.authorize("alpha", token)


def test_length_limit_is_enforced_even_for_a_configured_digest() -> None:
    boundary = "a" * 1024
    oversized = boundary + "a"
    authorizer = ProjectUploadAuthorizer((grant("alpha", boundary), grant("alpha", oversized)))

    assert authorizer.authorize("alpha", boundary) is None
    with pytest.raises(ProjectAccessError, match=r"^invalid_token$"):
        authorizer.authorize("alpha", oversized)


def test_default_empty_configuration_denies_uploads() -> None:
    settings = Settings(database_dsn=DATABASE_DSN)
    assert settings.snapshot_upload_grants == ()

    with pytest.raises(ProjectAccessError, match=r"^invalid_token$"):
        ProjectUploadAuthorizer(settings.snapshot_upload_grants).authorize("alpha", "fixture.alpha")


def test_config_rejects_raw_token_and_hides_its_value(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = "fixture.not-a-hash"
    monkeypatch.setenv(
        "AGENTICSEC_SNAPSHOT_UPLOAD_GRANTS",
        json.dumps([{"project_id": "alpha", "token_sha256": sample}]),
    )

    with pytest.raises(ValidationError, match="token_sha256") as caught:
        Settings(database_dsn=DATABASE_DSN)

    assert sample not in str(caught.value)
    assert sample not in repr(caught.value)
