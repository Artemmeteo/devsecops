import re
from collections import defaultdict
from collections.abc import Collection
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, TypeAdapter, ValidationError

from supply_chain_analyzer.json_input import decode_json
from supply_chain_analyzer.models import (
    AdvisoryDescription,
    AdvisoryTitle,
    Ecosystem,
    LayerDigest,
    PackageName,
    PackageUrl,
    PackageVersion,
    PackageVulnerability,
    RelativePath,
    Severity,
    VulnerabilityId,
    unique_advisory_text,
)


class InvalidTrivyReportError(ValueError):
    """The report is unusable. The exception contains only a stable error code."""


def _reject_null(value: object) -> object:
    if value is None:
        raise ValueError("unexpected_null")
    return value


# Go's omitempty omits nil result and inventory slices. Keep omission distinct
# from an explicit empty array in a report supplied to this parser.
type _Omittable[T] = Annotated[T | None, BeforeValidator(_reject_null)]
type _JsonArray[T] = Annotated[tuple[T, ...], Field(strict=False)]
_Opaque = Annotated[str, Field(max_length=4096, repr=False, exclude=True)]


class _DTO(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="ignore", hide_input_in_errors=True)


class _Engine(_DTO):
    version: Literal["0.77.0"] = Field(alias="Version")


class TrivyOS(_DTO):
    family: Ecosystem | Literal[""] = Field(alias="Family")
    name: _Opaque = Field(alias="Name")
    end_of_support: bool = Field(default=False, alias="EOSL")
    extended_support: bool = Field(default=False, alias="extended")
    supplier: _Opaque = Field(default="", alias="Supplier")


class _ImageConfig(_DTO):
    os: Ecosystem | Literal[""] = ""
    os_version: _Opaque = Field(default="", alias="os.version")


class _Metadata(_DTO):
    image_id: _Opaque = Field(default="", alias="ImageID")
    os: _Omittable[TrivyOS] = Field(default=None, alias="OS")
    image_config: _ImageConfig = Field(default_factory=_ImageConfig, alias="ImageConfig")


class _Identifier(_DTO):
    uid: _Opaque = Field(default="", alias="UID")
    purl: _Opaque = Field(default="", alias="PURL")
    bom_ref: _Opaque = Field(default="", alias="BOMRef")


class _Layer(_DTO):
    digest: _Opaque = Field(default="", alias="Digest")
    diff_id: _Opaque = Field(default="", alias="DiffID")


class TrivyPackage(_DTO):
    name: PackageName = Field(alias="Name")
    version: PackageVersion = Field(alias="Version")
    release: PackageVersion | Literal[""] = Field(default="", alias="Release")
    epoch: int = Field(default=0, ge=0, alias="Epoch")
    arch: Ecosystem | Literal[""] = Field(default="", alias="Arch")
    package_id: _Opaque = Field(default="", alias="ID")
    identifier: _Identifier = Field(default_factory=_Identifier, alias="Identifier")
    path: _Opaque = Field(default="", alias="FilePath")
    layer: _Layer = Field(default_factory=_Layer, alias="Layer")

    @property
    def installed_version(self) -> str:
        epoch = f"{self.epoch}:" if self.epoch else ""
        release = f"-{self.release}" if self.release else ""
        return f"{epoch}{self.version}{release}"


class _DataSource(_DTO):
    source_id: Ecosystem | Literal[""] = Field(default="", alias="ID")


type _TrivySeverity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_SEVERITY: dict[_TrivySeverity, Severity] = {
    "UNKNOWN": "unknown",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}
_SEVERITY_ORDER = {severity: rank for rank, severity in enumerate(_SEVERITY.values())}
_FIX_CONSTRAINT = re.compile(r"(?:~>|>=|<=|!=|>|<|=)\s*[A-Za-z0-9][A-Za-z0-9.!+_~:-]*")


class TrivyVulnerability(_DTO):
    vulnerability_id: VulnerabilityId = Field(alias="VulnerabilityID")
    name: PackageName = Field(alias="PkgName")
    installed_version: PackageVersion = Field(alias="InstalledVersion")
    severity: _TrivySeverity = Field(alias="Severity")
    fixed_version: _Opaque = Field(default="", alias="FixedVersion")
    package_id: _Opaque = Field(default="", alias="PkgID")
    identifier: _Identifier = Field(default_factory=_Identifier, alias="PkgIdentifier")
    path: _Opaque = Field(default="", alias="PkgPath")
    layer: _Layer = Field(default_factory=_Layer, alias="Layer")
    data_source: _DataSource = Field(default_factory=_DataSource, alias="DataSource")
    severity_source: Ecosystem | Literal[""] = Field(default="", alias="SeveritySource")
    title: AdvisoryTitle = Field(default=None, alias="Title")
    description: AdvisoryDescription = Field(default=None, alias="Description")


class TrivyResult(_DTO):
    target: _Opaque = Field(alias="Target")
    category: Ecosystem | Literal[""] = Field(default="", alias="Class")
    package_type: Ecosystem | Literal[""] = Field(default="", alias="Type")
    packages: _Omittable[_JsonArray[TrivyPackage]] = Field(default=None, alias="Packages")
    vulnerabilities: _JsonArray[TrivyVulnerability] = Field(default=(), alias="Vulnerabilities")


class TrivyReport(_DTO):
    schema_version: int = Field(alias="SchemaVersion", ge=2, le=2)
    engine: _Omittable[_Engine] = Field(default=None, alias="Trivy")
    artifact_type: Ecosystem | Literal[""] = Field(default="", alias="ArtifactType")
    artifact_name: _Opaque = Field(default="", alias="ArtifactName")
    metadata: _Metadata = Field(default_factory=_Metadata, alias="Metadata")
    results: _Omittable[_JsonArray[TrivyResult]] = Field(default=None, alias="Results")


def parse_trivy_report(raw: bytes) -> TrivyReport:
    """Project a schema-2 JSON report onto the observations used for vulnerability scanning."""
    try:
        document = decode_json(raw)
        return TrivyReport.model_validate(document)
    except ValueError, RecursionError:
        # JSON and Pydantic exceptions retain the original input.
        pass
    raise InvalidTrivyReportError("invalid_report")


_RELATIVE_PATH = TypeAdapter[str](RelativePath)
_PACKAGE_URL = TypeAdapter[str](PackageUrl)
_LAYER_DIGEST = TypeAdapter[str](LayerDigest)


def _safe_optional(adapter: TypeAdapter[str], value: str) -> str | None:
    if value:
        try:
            return adapter.validate_python(value, strict=True)
        except ValidationError:
            return None
    return None


def _coordinates(item: TrivyVulnerability | TrivyPackage) -> tuple[str, ...]:
    return (
        item.package_id,
        item.identifier.uid,
        item.identifier.bom_ref,
        item.identifier.purl,
        item.path,
        item.layer.digest,
        item.layer.diff_id,
    )


def _inventory_match(
    coordinates: tuple[str, ...], packages: Collection[TrivyPackage]
) -> TrivyPackage | None:
    match = None
    for package in packages:
        pairs = zip(coordinates, _coordinates(package), strict=True)
        if any(finding and inventory and finding != inventory for finding, inventory in pairs):
            continue
        if match is not None:
            return None
        match = package
    return match


def _fixed_versions(value: str) -> tuple[str, ...]:
    versions = (version.strip() for version in value.split(","))
    # Ruby advisory data also uses FixedVersion for requirement clauses.
    return tuple(
        sorted(
            {version for version in versions if version and not _FIX_CONSTRAINT.fullmatch(version)}
        )
    )


def _normalize(result: TrivyResult, lockfile_path: str | None) -> tuple[PackageVulnerability, ...]:
    inventory: defaultdict[tuple[str, str], set[TrivyPackage]] = defaultdict(set)
    for package in result.packages or ():
        inventory[package.name, package.installed_version].add(package)

    groups: defaultdict[tuple[str, ...], list[PackageVulnerability]] = defaultdict(list)
    for item in result.vulnerabilities:
        package_key = (item.name, item.installed_version)
        coords = _coordinates(item)
        package = _inventory_match(coords, inventory.get(package_key, ()))
        purl = item.identifier.purl
        layer_digest = item.layer.digest
        if package is not None:
            coords = tuple(a or b for a, b in zip(coords, _coordinates(package), strict=True))
            purl = purl or package.identifier.purl
            layer_digest = layer_digest or package.layer.digest
        source = item.data_source.source_id or item.severity_source
        key = (item.vulnerability_id, *package_key, source, *coords)
        groups[key].append(
            PackageVulnerability(
                vulnerability_id=item.vulnerability_id,
                severity=_SEVERITY[item.severity],
                package_name=item.name,
                installed_version=item.installed_version,
                fixed_versions=_fixed_versions(item.fixed_version),
                ecosystem=result.package_type or None,
                purl=_safe_optional(_PACKAGE_URL, purl),
                lockfile_path=lockfile_path,
                layer_digest=_safe_optional(_LAYER_DIGEST, layer_digest),
                title=item.title,
                description=item.description,
            )
        )

    findings: list[PackageVulnerability] = []
    for _, group in sorted(groups.items()):
        finding = max(group, key=lambda row: _SEVERITY_ORDER[row.severity])
        fixes = tuple(sorted({version for row in group for version in row.fixed_versions}))
        findings.append(
            finding.model_copy(
                update={
                    "fixed_versions": fixes,
                    "title": unique_advisory_text(row.title for row in group),
                    "description": unique_advisory_text(row.description for row in group),
                }
            )
        )
    return tuple(findings)


def normalize_trivy_vulnerabilities(
    result: TrivyResult, *, known_lockfiles: Collection[str] = ()
) -> tuple[PackageVulnerability, ...]:
    """Normalize one target with an optional allowlist of verified filesystem lockfiles.

    Duplicate findings from the same advisory source keep the highest reported
    severity and the union of reported fix versions. Each text field survives
    only when all nonempty values agree.
    """
    path = None
    if result.category == "lang-pkgs" and result.target in known_lockfiles:
        path = _safe_optional(_RELATIVE_PATH, result.target)
    try:
        return _normalize(result, path)
    except ValidationError:
        pass
    raise InvalidTrivyReportError("invalid_report")
