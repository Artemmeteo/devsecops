from collections.abc import Collection
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from code_analyzer.models import relative_path

type SemgrepDisposition = Literal[
    "outside_target",
    "service_directory",
    "unsupported_file_type",
    "no_rules",
    "file_too_large",
    "selected",
]

# Match exact directory components anywhere in the project-relative path.
_SERVICE_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".svn",
        ".tox",
        ".venv",
        "__pycache__",
        "node_modules",
        "vendor",
    }
)

# Extension-based scope for the project's SAST languages in Semgrep CE 1.187.0.
_SUFFIXES_BY_LANGUAGE = {
    "c": (".c", ".h"),
    "cpp": (
        ".cc",
        ".cpp",
        ".cxx",
        ".c++",
        ".pcc",
        ".tpp",
        ".C",
        ".h",
        ".hh",
        ".hpp",
        ".hxx",
        ".inl",
        ".ipp",
    ),
    "csharp": (".cs",),
    "go": (".go",),
    "java": (".java",),
    "javascript": (".cjs", ".js", ".jsx", ".mjs"),
    "kotlin": (".kt", ".kts", ".ktm"),
    "php": (".php", ".tpl", ".phtml"),
    "python": (".py", ".pyi"),
    "ruby": (".rb",),
    "rust": (".rs",),
    "scala": (".scala",),
    "swift": (".swift",),
    "typescript": (".ts", ".tsx"),
}
_LANGUAGES_BY_SUFFIX = {
    extension: tuple(
        language for language, suffixes in _SUFFIXES_BY_LANGUAGE.items() if extension in suffixes
    )
    for extension in {suffix for suffixes in _SUFFIXES_BY_LANGUAGE.values() for suffix in suffixes}
}
_EXCLUDED_SUFFIXES = (".min.js", ".d.ts")


class SourceFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True, strict=True)

    path: Annotated[str, AfterValidator(relative_path)]
    size: int = Field(ge=0)


class SourceLimits(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True, strict=True)

    max_files: int = Field(default=10_000, ge=0, le=10_000)
    max_file_bytes: int = Field(default=64 * 1024**2, ge=0, le=64 * 1024**2)
    max_total_bytes: int = Field(default=512 * 1024**2, ge=0, le=512 * 1024**2)


class ScopeError(ValueError):
    """The selected source files exceed the materialization budget."""


@dataclass(frozen=True)
class SemgrepSource:
    path: str
    size: int
    languages: tuple[str, ...]
    disposition: SemgrepDisposition


@dataclass(frozen=True)
class SemgrepSourceInventory:
    files: tuple[SemgrepSource, ...]

    @property
    def selected_paths(self) -> tuple[str, ...]:
        """Project-relative paths to materialize for Semgrep."""
        return tuple(file.path for file in self.files if file.disposition == "selected")

    @property
    def expected(self) -> int:
        return sum(
            file.disposition in {"selected", "no_rules", "file_too_large"} for file in self.files
        )


def _classify(
    path: PurePosixPath,
    prefix: str,
    rule_languages: frozenset[str],
    size: int,
    max_file_bytes: int,
) -> tuple[tuple[str, ...], SemgrepDisposition]:
    if not path.as_posix().startswith(prefix):
        return (), "outside_target"
    if not _SERVICE_DIRECTORIES.isdisjoint(path.parts[:-1]):
        return (), "service_directory"
    languages = _LANGUAGES_BY_SUFFIX.get(path.suffix, ())
    if not languages or path.name.endswith(_EXCLUDED_SUFFIXES):
        return (), "unsupported_file_type"
    if rule_languages.isdisjoint(languages):
        return languages, "no_rules"
    if size > max_file_bytes:
        return languages, "file_too_large"
    return languages, "selected"


def select_semgrep_sources(
    files: list[SourceFile],
    source_root: str | None,
    rule_languages: Collection[str],
    limits: SourceLimits,
) -> SemgrepSourceInventory:
    """Classify verified source files in path order and enforce the materialization budget."""
    prefix = "" if source_root is None else relative_path(source_root) + "/"
    available_languages = frozenset(rule_languages)
    classified: list[SemgrepSource] = []
    selected_count = selected_bytes = 0
    for file in sorted(files, key=lambda file: file.path):
        languages, disposition = _classify(
            PurePosixPath(file.path), prefix, available_languages, file.size, limits.max_file_bytes
        )
        classified.append(SemgrepSource(file.path, file.size, languages, disposition))
        if disposition == "selected":
            selected_count += 1
            selected_bytes += file.size

    if selected_count > limits.max_files:
        raise ScopeError("too_many_files")
    if selected_bytes > limits.max_total_bytes:
        raise ScopeError("workspace_too_large")
    return SemgrepSourceInventory(tuple(classified))
