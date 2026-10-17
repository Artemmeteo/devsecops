from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, TypeAdapter

from secret_scanner.application.policies.redaction import Fingerprinter
from secret_scanner.domain.coordinates import span_offsets
from secret_scanner.domain.models import (
    Finding,
    NativeEvidence,
    Position,
    ReasonCode,
    ScanRequest,
    Span,
)


class NativeRow(BaseModel):
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)


class CredLine(NativeRow):
    path: str = Field(repr=False)
    line_num: int = Field(ge=1)
    value_start: int = Field(ge=0)
    value_end: int = Field(gt=0)
    value: SecretStr = Field(repr=False)
    entropy: float | None = Field(default=None, ge=0, le=64, allow_inf_nan=False)


class CredFinding(NativeRow):
    rule: str = Field(repr=False)
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: Literal["weak", "moderate", "strong"] | None = None
    ml_probability: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    line_data_list: list[CredLine] = Field(min_length=1, max_length=1000, repr=False)


class BetterFinding(NativeRow):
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
    backend: Literal["credsweeper", "betterleaks"],
    request: ScanRequest,
    source_root: Path,
    fingerprinter: Fingerprinter,
    allowed_rules: frozenset[str],
) -> tuple[Finding, ...]:
    files = {f.path: f for f in request.files}
    result = []

    def path_name(raw: str) -> str:
        path = Path(raw)
        if not path.is_absolute():
            path = source_root / path
        if path.is_symlink() or not path.resolve().is_relative_to(source_root.resolve()):
            raise ValueError("native_report_path")
        relative = path.resolve().relative_to(source_root.resolve()).as_posix()
        if relative not in files:
            raise ValueError("native_report_unknown_file")
        return relative

    if backend == "credsweeper":
        rows = TypeAdapter(list[CredFinding]).validate_json(payload)
        for row in rows:
            if row.rule not in allowed_rules:
                raise ValueError("native_rule_not_allowlisted")
            for line in row.line_data_list:
                path = path_name(line.path)
                span = Span(
                    start=Position(line=line.line_num, column=line.value_start + 1),
                    end=Position(line=line.line_num, column=line.value_end + 1),
                )
                a, b = span_offsets(files[path].content, span)
                value = files[path].content.get_secret_value()[a:b]
                if value != line.value.get_secret_value():
                    raise ValueError("native_span_mismatch")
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
                            rule_id=row.rule,
                            category=row.rule,
                            severity=row.severity,
                            ml_probability=row.ml_probability,
                            entropy=line.entropy,
                            confidence_level=row.confidence,
                        ),
                    )
                )
    else:
        better = TypeAdapter(list[BetterFinding]).validate_json(payload)
        for finding_row in better:
            if finding_row.RuleID not in allowed_rules:
                raise ValueError("native_rule_not_allowlisted")
            path = path_name(finding_row.File)
            text = files[path].content.get_secret_value()
            lines = text.splitlines(keepends=True)
            if finding_row.StartLine > len(lines) or finding_row.EndLine > len(lines):
                raise ValueError("native_line_bounds")
            byte_prefix = (
                lines[finding_row.StartLine - 1]
                .encode()[: finding_row.StartColumn - 1]
                .decode("utf-8")
            )
            start = sum(len(s) for s in lines[: finding_row.StartLine - 1]) + len(byte_prefix)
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
            from bisect import bisect_right

            def offsets_span(text: str, start: int, end: int) -> Span:
                starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]

                def position(point: int) -> Position:
                    line = bisect_right(starts, point) - 1
                    return Position(line=line + 1, column=point - starts[line] + 1)

                return Span(start=position(start), end=position(end))

            span = offsets_span(text, start + offset, start + offset + len(value))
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
