from pathlib import Path
from typing import Literal

from pydantic import TypeAdapter

from supply_chain_analyzer.databases import Digest
from supply_chain_analyzer.models import _Model

# Hatch installs the same directory beside this module in a wheel.
_package = Path(__file__).resolve().parent
RUNTIME = _package / "runtime"
if not RUNTIME.is_dir():
    RUNTIME = _package.parents[1] / "runtime"


class Artifact(_Model):
    url: str
    archive_sha256: Digest
    binary_sha256: Digest


class Release(_Model):
    version: str
    origin: str
    artifacts: dict[Literal["linux/amd64", "linux/arm64"], Artifact]


def releases() -> dict[Literal["trivy", "grype", "skopeo"], Release]:
    return TypeAdapter(dict[Literal["trivy", "grype", "skopeo"], Release]).validate_json(
        (RUNTIME / "releases.json").read_bytes()
    )
