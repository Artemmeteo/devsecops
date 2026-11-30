import re
from collections.abc import Iterable
from hashlib import sha256
from hmac import compare_digest
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agenticsec.project_inputs.models import Digest

_MAX_TOKEN_LENGTH = 1024
_BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")


class ProjectUploadGrant(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True, strict=True)

    project_id: str = Field(min_length=1)
    token_sha256: Digest = Field(repr=False)


class ProjectAccessError(ValueError):
    def __init__(self, code: Literal["invalid_token", "project_access_denied"]) -> None:
        self.code = code
        super().__init__(code)


class ProjectUploadAuthorizer:
    def __init__(self, grants: Iterable[ProjectUploadGrant]) -> None:
        self._grants = tuple(grants)

    def allowed_projects(self, bearer_token: str | None) -> frozenset[str]:
        if (
            bearer_token is None
            or len(bearer_token) > _MAX_TOKEN_LENGTH
            or not _BEARER_TOKEN.fullmatch(bearer_token)
        ):
            raise ProjectAccessError("invalid_token")

        digest = sha256(bearer_token.encode("ascii")).hexdigest()
        authorized_projects = frozenset(
            grant.project_id for grant in self._grants if compare_digest(digest, grant.token_sha256)
        )
        if not authorized_projects:
            raise ProjectAccessError("invalid_token")
        return authorized_projects

    def authorize(self, project_id: str, bearer_token: str | None) -> None:
        if project_id not in self.allowed_projects(bearer_token):
            raise ProjectAccessError("project_access_denied")
