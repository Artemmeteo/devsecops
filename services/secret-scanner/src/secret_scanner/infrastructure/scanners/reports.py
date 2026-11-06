from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, TypeAdapter

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.domain.coordinates import line_starts, offsets_span
from secret_scanner.domain.models import (
    Finding,
    NativeEvidence,
    ReasonCode,
    ScanRequest,
)


class BetterFinding(BaseModel):
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    RuleID: str = Field(repr=False)
    File: str = Field(repr=False)
    StartLine: int = Field(ge=1)
    EndLine: int = Field(ge=1)
    StartColumn: int = Field(ge=1)
    EndColumn: int = Field(ge=1)
    Match: SecretStr = Field(repr=False)
    Secret: SecretStr = Field(repr=False)
    Entropy: float | None = Field(default=None, ge=0, le=64, allow_inf_nan=False)


def report_findings(
    payload: bytes,
    backend: Literal["betterleaks"],
    request: ScanRequest,
    source_root: Path,
    fingerprinter: Fingerprinter,
    allowed_rules: frozenset[str],
) -> tuple[Finding, ...]:
    files = {f.path: f for f in request.files}
    result = []
    indexes: dict[str, tuple[int, ...]] = {}

    def index_for(path: str) -> tuple[int, ...]:
        if path not in indexes:
            indexes[path] = line_starts(files[path].content.get_secret_value())
        return indexes[path]

    def path_name(raw: str) -> str:
        path = Path(raw)
        if not path.is_absolute():
            path = source_root / path
        if path.is_symlink() or not path.resolve().is_relative_to(source_root.resolve()):
            raise ValueError("native_report_path")
        index, _, relative = (
            path.resolve().relative_to(source_root.resolve()).as_posix().partition("/")
        )
        if (
            not index.isdigit()
            or int(index) >= len(request.files)
            or request.files[int(index)].path != relative
        ):
            raise ValueError("native_report_unknown_file")
        return relative

    better = TypeAdapter(list[BetterFinding]).validate_json(payload)
    for finding_row in better:
        if finding_row.RuleID not in allowed_rules:
            raise ValueError("native_rule_not_allowlisted")
        path = path_name(finding_row.File)
        text = files[path].content.get_secret_value()
        starts = index_for(path)
        if finding_row.StartLine > len(starts) or finding_row.EndLine > len(starts):
            raise ValueError("native_line_bounds")
        line_start = starts[finding_row.StartLine - 1]
        line_end = (
            starts[finding_row.StartLine] - 1 if finding_row.StartLine < len(starts) else len(text)
        )
        encoded = text[line_start:line_end].encode("utf-8")
        byte_column = finding_row.StartColumn - 1
        if byte_column > len(encoded):
            raise ValueError("native_column_bounds")
        byte_prefix = encoded[:byte_column].decode("utf-8")
        start = line_start + len(byte_prefix)
        match = finding_row.Match.get_secret_value()
        value = finding_row.Secret.get_secret_value()
        offset = match.find(value)
        if (
            not value
            or offset < 0
            or match.find(value, offset + 1) >= 0
            or text[start : start + len(match)] != match
        ):
            raise ValueError("native_transformed_span_unsupported")
        span = offsets_span(starts, start + offset, start + offset + len(value))
        result.append(
            Finding(
                path=path,
                span=span,
                secret_type=None,
                score=None,
                decision_source="external_scanner",
                reason_codes=(ReasonCode.rule_match,),
                fingerprint=fingerprinter.fingerprint(SecretStr(value)),
                native=NativeEvidence(
                    backend=backend,
                    rule_id=finding_row.RuleID,
                    category=finding_row.RuleID,
                    entropy=finding_row.Entropy,
                ),
            )
        )
    return tuple(result)
