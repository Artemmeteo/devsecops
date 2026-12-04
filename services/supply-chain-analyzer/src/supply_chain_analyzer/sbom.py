"""Bounded identity projection for SPDX and CycloneDX JSON documents."""

import re
from typing import Annotated, Literal
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from supply_chain_analyzer.json_input import decode_json
from supply_chain_analyzer.models import PackageName, PackageUrl, PackageVersion, ScannerFailure

SPDX = "application/spdx+json"
CYCLONEDX = "application/vnd.cyclonedx+json"
MAX_BYTES = 16 * 1024**2
MAX_COMPONENTS = 20_000
_NAME = TypeAdapter[str](PackageName)
_VERSION = TypeAdapter[str](PackageVersion)
_PURL = TypeAdapter[str](PackageUrl)


class _Wire(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True, frozen=True)


class Component(_Wire):
    name: str | None
    version: str | None
    purl: str | None
    eligible: bool


class SbomInventory(_Wire):
    components: tuple[Component, ...]


def _safe(adapter: TypeAdapter[str], value: str | None) -> str | None:
    try:
        return adapter.validate_python(value, strict=True)
    except ValidationError:
        return None


def component(name: str, version: str | None, purl: str | None) -> Component:
    safe_name = _safe(_NAME, name)
    safe_purl = _safe(_PURL, purl)
    purl_version = None
    if safe_purl:
        coordinate = safe_purl.partition("#")[0].partition("?")[0]
        if "@" in coordinate:
            purl_version = unquote(coordinate.rsplit("@", 1)[1])
    exact = _safe(_VERSION, version or purl_version)
    if version and purl_version and version != purl_version:
        exact = None
    if exact and (
        exact.lower() in {"none", "noassertion", "unknown", "latest", "any"}
        or "x" in exact.lower().split(".")
        or exact.startswith("~")
    ):
        exact = None
    return Component(
        name=safe_name,
        version=exact,
        purl=safe_purl,
        eligible=bool(safe_name and exact and (not purl or safe_purl)),
    )


class _Ref(_Wire):
    reference_type: str = Field(alias="referenceType")
    locator: str = Field(alias="referenceLocator")


class _Package(_Wire):
    name: Annotated[str, Field(min_length=1)]
    SPDXID: Annotated[str, Field(pattern=r"^SPDXRef-[a-zA-Z0-9.-]+$")]
    version: str = Field(alias="versionInfo", default="")
    external_refs: list[_Ref] = Field(alias="externalRefs", default_factory=list)


class _Creation(_Wire):
    created: str
    creators: list[str] = Field(min_length=1)


class _Spdx(_Wire):
    SPDXID: Literal["SPDXRef-DOCUMENT"]
    name: str = Field(min_length=1)
    namespace: str = Field(alias="documentNamespace", min_length=1)
    license_id: Literal["CC0-1.0"] = Field(alias="dataLicense")
    creation_info: _Creation = Field(alias="creationInfo")
    packages: list[_Package] = Field(default_factory=list, max_length=MAX_COMPONENTS)


class _CdxComponent(_Wire):
    type: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version: str = ""
    purl: str = ""
    components: list[_CdxComponent] = Field(default_factory=list, max_length=MAX_COMPONENTS)


class _Metadata(_Wire):
    component: _CdxComponent | None = None


class _Cdx(_Wire):
    version: int = Field(default=1, ge=1)
    components: list[_CdxComponent] = Field(default_factory=list, max_length=MAX_COMPONENTS)
    metadata: _Metadata = Field(default_factory=_Metadata)


def _cyclonedx(document: object) -> tuple[Component, ...]:
    bom = _Cdx.model_validate(document)
    pending = list(reversed(bom.components))
    subject = bom.metadata.component
    if subject:
        if subject.purl or (subject.type in {"library", "application"} and subject.version):
            pending.append(subject)
        else:
            pending.extend(reversed(subject.components))
    items: list[Component] = []
    while pending:
        row = pending.pop()
        if len(items) >= MAX_COMPONENTS:
            raise ValueError("component_limit")
        items.append(component(row.name, row.version, row.purl or None))
        pending.extend(reversed(row.components))
    return tuple(items)


def _spdx(document: object) -> tuple[Component, ...]:
    packages = _Spdx.model_validate(document).packages
    ids: set[str] = set()
    items: list[Component] = []
    for package in packages:
        purls = {ref.locator for ref in package.external_refs if ref.reference_type == "purl"}
        if package.SPDXID in ids or len(purls) > 1:
            raise ValueError("ambiguous_package")
        ids.add(package.SPDXID)
        items.append(component(package.name, package.version, next(iter(purls), None)))
    return tuple(items)


def inspect_sbom(raw: bytes, media_type: str | None) -> SbomInventory | ScannerFailure:
    """Validate the supported identity-bearing fields. External references are never resolved."""
    parts = media_type.split(";") if media_type is not None else []
    mime = parts[0].strip().lower() if parts else None
    if mime is not None and mime not in {SPDX, CYCLONEDX}:
        return ScannerFailure(category="permanent", code="unsupported_format")
    declared_version = None
    for parameter in parts[1:]:
        key, _, value = parameter.partition("=")
        if mime == CYCLONEDX and key.strip().lower() == "version":
            if declared_version is not None:
                return ScannerFailure(category="permanent", code="invalid_input")
            declared_version = value.strip()
            if declared_version.startswith('"') and declared_version.endswith('"'):
                declared_version = declared_version[1:-1]
    if len(raw) > MAX_BYTES:
        return ScannerFailure(category="permanent", code="input_limit")
    try:
        return _inspect(decode_json(raw), mime, declared_version)
    except ValueError, RecursionError:
        return ScannerFailure(category="permanent", code="invalid_input")


def _inspect(
    doc: object, mime: str | None, declared_version: str | None
) -> SbomInventory | ScannerFailure:
    if not isinstance(doc, dict):
        return ScannerFailure(category="permanent", code="invalid_input")
    if mime is None:
        mime = SPDX if "spdxVersion" in doc else CYCLONEDX
    if mime == SPDX:
        version = doc.get("spdxVersion")
        if (
            not isinstance(version, str)
            or not re.fullmatch(r"SPDX-[0-9]+\.[0-9]+", version)
            or "bomFormat" in doc
        ):
            raise ValueError("invalid_spdx")
        if version != "SPDX-2.3":
            return ScannerFailure(category="permanent", code="unsupported_format")
        items = _spdx(doc)
    else:
        if (
            doc.get("bomFormat") != "CycloneDX"
            or (declared_version is not None and declared_version != doc.get("specVersion"))
            or "spdxVersion" in doc
            or not isinstance(doc.get("specVersion"), str)
        ):
            raise ValueError("invalid_cyclonedx")
        if not re.fullmatch(r"[0-9]+\.[0-9]+", doc["specVersion"]):
            raise ValueError("invalid_cyclonedx_version")
        if doc["specVersion"] not in {"1.5", "1.6"}:
            return ScannerFailure(category="permanent", code="unsupported_format")
        items = _cyclonedx(doc)
    return SbomInventory(components=items)


def read_grype_inventory(raw: bytes) -> SbomInventory:
    """Read the CycloneDX output of the pinned Grype presenter."""
    doc = decode_json(raw)
    if (
        not isinstance(doc, dict)
        or doc.get("bomFormat") != "CycloneDX"
        or doc.get("specVersion") != "1.7"
    ):
        raise ValueError("invalid_inventory")
    return SbomInventory(components=_cyclonedx(doc))
