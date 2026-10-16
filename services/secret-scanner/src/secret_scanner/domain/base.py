"""Shared value types; no framework or I/O dependencies."""

import unicodedata
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


class ValueModel(BaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        validate_default=True,
        allow_inf_nan=False,
    )


def relative_path(value: str) -> str:
    if (
        value.startswith("/")
        or "\\" in value
        or ":" in value
        or any(part in {"", ".", ".."} for part in value.split("/"))
        or any(unicodedata.category(char).startswith("C") for char in value)
    ):
        raise ValueError("invalid_relative_path")
    return value


RelativePath = Annotated[str, Field(min_length=1, max_length=1024), AfterValidator(relative_path)]
Identifier = Annotated[
    str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
]
Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Probability = Annotated[float, Field(ge=0, le=1)]
