"""Read local exports only; raw contents never enter diagnostics or feature metadata."""

import binascii
import csv
import hashlib
import json
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
from typing import Any, Literal

from pydantic import SecretStr

from secret_scanner.domain.coordinates import span_offsets
from secret_scanner.domain.dataset import CanonicalSample
from secret_scanner.domain.models import Position, Span
from secret_scanner.infrastructure.data.labels import map_label


def safe_file(root: Path, relative: str) -> Path:
    path = root / relative
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("invalid_export_path")
    return path


@lru_cache(maxsize=8)
def read_source(target: Path) -> tuple[str, list[str], list[int]]:
    text = target.read_bytes().decode("utf-8")
    lines = text.split("\n")
    starts = [0, *accumulate(len(line) + 1 for line in lines)]
    return text, lines, starts


def source_details(
    root: Path, path: str, line_start: int, line_end: int, col_start: int, col_end: int
) -> tuple[
    Span | None,
    str,
    str,
    Literal["available", "missing_file", "invalid_span", "invalid_encoding", "line_annotation"],
]:
    target = safe_file(root, path)
    if not target.is_file():
        return None, "", "", "missing_file"
    try:
        text, lines, starts = read_source(target)
    except UnicodeDecodeError:
        return None, "", "", "invalid_encoding"
    try:
        if not 1 <= line_start <= line_end <= len(lines):
            raise ValueError("invalid_lines")  # noqa: TRY301 - audit invalid source coordinates
        if col_start < 0 or col_end < 0:
            span = Span(
                start=Position(line=line_start, column=1),
                end=Position(line=line_end, column=len(lines[line_end - 1]) + 1),
            )
            return (
                span,
                "",
                "\n".join(lines[max(0, line_start - 2) : line_end + 1])[:2048],
                "line_annotation",
            )
        span = Span(
            start=Position(line=line_start, column=col_start + 1),
            end=Position(line=line_end, column=col_end + 1),
        )
        if col_start > len(lines[line_start - 1]) or col_end > len(lines[line_end - 1]):
            raise ValueError("invalid_columns")  # noqa: TRY301 - audit invalid source coordinates
        start, end = starts[line_start - 1] + col_start, starts[line_end - 1] + col_end
        return (
            span,
            text[start:end],
            text[max(0, start - 128) : min(len(text), end + 128)][:2048],
            "available",
        )
    except (ValueError, IndexError):
        return None, "", "", "invalid_span"


def import_creddata(root: Path, revision: str) -> tuple[list[CanonicalSample], dict[str, str]]:
    snapshot = json.loads((root / "snapshot.json").read_text())
    origins = {
        f"{binascii.crc32(bytes.fromhex(key)):08x}": (key[:40], url.lower().removesuffix(".git"))
        for key, url in snapshot.items()
    }
    records = []
    files = {}
    for meta in sorted((root / "meta").glob("*.csv")):
        for row in csv.DictReader(meta.open()):
            label = map_label(
                "creddata", row["GroundTruth"], row["Category"], row["CryptographyKey"]
            )
            path = row["FilePath"]
            span, value, context, status = source_details(
                root,
                path,
                int(row["LineStart"]),
                int(row["LineEnd"]),
                int(row["ValueStart"] or -1),
                int(row["ValueEnd"] or -1),
            )
            commit, origin = origins.get(row["RepoName"], (None, row["RepoName"]))
            records.append(
                CanonicalSample(
                    source="creddata",
                    source_revision=revision,
                    sample_id="creddata-" + row["Id"],
                    repository_id="creddata-" + row["RepoName"],
                    repository_group=hashlib.sha256(origin.encode()).hexdigest(),
                    commit=commit,
                    original_coordinates=(
                        int(row["LineStart"]),
                        int(row["LineEnd"]),
                        int(row["ValueStart"] or -1),
                        int(row["ValueEnd"] or -1),
                    ),
                    original_crypto=row["CryptographyKey"],
                    original_predefined_pattern=row["PredefinedPattern"],
                    path=path,
                    span=span,
                    raw_value=SecretStr(value),
                    context=SecretStr(context),
                    original_label=row["GroundTruth"],
                    original_binary_label=True
                    if row["GroundTruth"] == "T"
                    else False
                    if row["GroundTruth"] == "F"
                    else None,
                    binary_label=label.binary,
                    normalized_label=label.label,
                    original_category=row["Category"],
                    normalized_category=label.category,
                    label_provenance="CredData manual binary review; Category is rule match",
                    label_quality=label.quality,
                    audit_reasons=label.reasons,
                    context_status=status,
                )
            )
            if status in {"available", "line_annotation"} and path not in files:
                files[path] = read_source(safe_file(root, path))[0]
    return records, files


def import_secretbench(
    export: Path,
    file_root: Path,
    revision: str,
    *,
    column_base: int,
    end_inclusive: bool,
    bracket_wrapped: bool,
) -> tuple[list[CanonicalSample], dict[str, str]]:
    """JSONL BigQuery export plus content-relative file_identifier; no guessed coordinates.

    Export must include content_path when file_identifier alone is not a relative file.
    Secret wrapping is explicitly selected by caller, never stripped heuristically.
    """
    records = []
    files = {}
    for line in export.read_text().splitlines():
        row: dict[str, Any] = json.loads(line)
        relative = row.get("content_path", row["file_identifier"])
        raw = safe_file(file_root, relative).read_bytes().decode("utf-8")
        path = "secretbench/" + str(row["repo_identifier"]) + "/" + str(row["file_identifier"])
        span = Span(
            start=Position(
                line=int(row["start_line"]), column=int(row["start_column"]) - column_base + 1
            ),
            end=Position(
                line=int(row["end_line"]),
                column=int(row["end_column"]) - column_base + 1 + int(end_inclusive),
            ),
        )
        start, end = span_offsets(SecretStr(raw), span)
        expected = row["secret"]
        if bracket_wrapped:
            if not (expected.startswith("[") and expected.endswith("]")):
                raise ValueError("invalid_secret_wrapping")
            expected = expected[1:-1]
        if raw[start:end] != expected:
            raise ValueError("export_span_value_mismatch")
        label = map_label("secretbench", str(row["label"]), row["category"])
        origin = "https://github.com/" + row["repo_name"].lower().removesuffix(".git")
        records.append(
            CanonicalSample(
                source="secretbench",
                source_revision=revision,
                sample_id="secretbench-" + str(row["id"]),
                repository_id="secretbench-" + str(row["repo_identifier"]),
                repository_group=hashlib.sha256(origin.encode()).hexdigest(),
                commit=row.get("commit_id"),
                original_coordinates=(
                    int(row["start_line"]),
                    int(row["end_line"]),
                    int(row["start_column"]),
                    int(row["end_column"]),
                ),
                path=path,
                span=span,
                raw_value=SecretStr(expected),
                context=SecretStr(raw[max(0, start - 128) : end + 128][:2048]),
                original_label=str(row["label"]),
                original_binary_label=str(row["label"]).lower() == "true",
                binary_label=label.binary,
                normalized_label=label.label,
                original_category=row["category"],
                normalized_category=label.category,
                label_provenance=(
                    "SecretBench manual binary review; source policy may include public identifiers"
                ),
                label_quality=label.quality,
                audit_reasons=label.reasons,
                context_status="available",
            )
        )
        files[path] = raw
    return records, files
