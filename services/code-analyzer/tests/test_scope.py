import pytest
from pydantic import ValidationError

from code_analyzer.scope import ScopeError, SourceFile, SourceLimits, select_semgrep_sources


def _sources(*files: tuple[str, int]) -> list[SourceFile]:
    return [SourceFile(path=path, size=size) for path, size in files]


def test_classifies_project_relative_paths_within_nested_target() -> None:
    files = _sources(
        ("packages/app/main.go", 5),
        ("packages/app/testdata/sample.go", 5),
        ("packages/app/tests/check.tsx", 5),
        ("packages/app/tests/check.py", 5),
        ("packages/app/tests/Probe.kt", 5),
        ("packages/app/examples/Probe.swift", 5),
        ("packages/app/examples/probe.rs", 5),
        ("packages/app/examples/Probe.scala", 5),
        ("packages/app/README.md", 100),
        ("packages/app/types.d.ts", 5),
        ("packages/app/generated.min.js", 5),
        ("packages/app/src/node_modules/lib/index.js", 100),
        ("packages/app/src/node_modules_example/index.js", 5),
        ("packages/app-other/main.go", 100),
        ("packages/app", 100),
        ("packages/main.go", 100),
    )

    inventory = select_semgrep_sources(
        files,
        "packages/app",
        {"go", "javascript", "python", "typescript"},
        SourceLimits(max_files=5, max_file_bytes=5, max_total_bytes=25),
    )

    assert inventory.selected_paths == (
        "packages/app/main.go",
        "packages/app/src/node_modules_example/index.js",
        "packages/app/testdata/sample.go",
        "packages/app/tests/check.py",
        "packages/app/tests/check.tsx",
    )
    assert inventory.expected == 9
    assert {file.path: (file.languages, file.disposition) for file in inventory.files} == {
        "packages/app": ((), "outside_target"),
        "packages/app/README.md": ((), "unsupported_file_type"),
        "packages/app/types.d.ts": ((), "unsupported_file_type"),
        "packages/app/generated.min.js": ((), "unsupported_file_type"),
        "packages/app/examples/Probe.scala": (("scala",), "no_rules"),
        "packages/app/examples/Probe.swift": (("swift",), "no_rules"),
        "packages/app/examples/probe.rs": (("rust",), "no_rules"),
        "packages/app/main.go": (("go",), "selected"),
        "packages/app/src/node_modules/lib/index.js": ((), "service_directory"),
        "packages/app/src/node_modules_example/index.js": (("javascript",), "selected"),
        "packages/app/testdata/sample.go": (("go",), "selected"),
        "packages/app/tests/Probe.kt": (("kotlin",), "no_rules"),
        "packages/app/tests/check.py": (("python",), "selected"),
        "packages/app/tests/check.tsx": (("typescript",), "selected"),
        "packages/app-other/main.go": ((), "outside_target"),
        "packages/main.go": ((), "outside_target"),
    }


@pytest.mark.parametrize("languages", [("c",), ("cpp",), ("c", "cpp")])
def test_counts_shared_header_once_with_rules_for_either_language(
    languages: tuple[str, ...],
) -> None:
    inventory = select_semgrep_sources(
        _sources(("include/shared.h", 4)),
        None,
        languages,
        SourceLimits(max_files=1, max_total_bytes=4),
    )

    assert inventory.expected == 1
    assert inventory.selected_paths == ("include/shared.h",)
    assert inventory.files[0].languages == ("c", "cpp")


def test_distinguishes_c_source_from_uppercase_cpp_extension() -> None:
    inventory = select_semgrep_sources(
        _sources(("entry.c", 1), ("entry.C", 1), ("include/entry.hpp", 1)),
        None,
        {"cpp"},
        SourceLimits(),
    )

    assert inventory.expected == 3
    assert inventory.selected_paths == ("entry.C", "include/entry.hpp")
    assert inventory.files[1].disposition == "no_rules"


def test_service_directory_policy_also_applies_to_the_target_root() -> None:
    inventory = select_semgrep_sources(
        _sources(("src/.git/hooks/check.py", 10)),
        "src/.git/hooks",
        {"python"},
        SourceLimits(max_files=0, max_total_bytes=0),
    )

    assert inventory.expected == 0
    assert inventory.selected_paths == ()
    assert inventory.files[0].disposition == "service_directory"


def test_tracks_per_file_skips_without_charging_workspace_budget() -> None:
    inventory = select_semgrep_sources(
        _sources(("large.py", 5), ("ready.py", 4), ("uncovered.rb", 7)),
        None,
        {"python"},
        SourceLimits(max_files=1, max_file_bytes=4, max_total_bytes=4),
    )

    assert inventory.expected == 3
    assert inventory.selected_paths == ("ready.py",)
    assert [(file.size, file.disposition) for file in inventory.files] == [
        (5, "file_too_large"),
        (4, "selected"),
        (7, "no_rules"),
    ]


@pytest.mark.parametrize(
    ("limits", "reason"),
    [
        (SourceLimits(max_files=1), "too_many_files"),
        (SourceLimits(max_total_bytes=4), "workspace_too_large"),
        (SourceLimits(max_files=1, max_total_bytes=4), "too_many_files"),
    ],
)
def test_rejects_entire_selection_when_aggregate_budget_is_exceeded(
    limits: SourceLimits, reason: str
) -> None:
    files = _sources(("b.py", 3), ("a.py", 2))
    with pytest.raises(ScopeError, match=f"^{reason}$"):
        select_semgrep_sources(files, None, {"python"}, limits)


def test_inventory_is_independent_of_file_and_language_input_order() -> None:
    files = (("z.h", 2), ("a.cpp", 1), ("b.rb", 3), ("c.txt", 5))
    limits = SourceLimits()
    inventory = select_semgrep_sources(_sources(*files), None, ("cpp", "c"), limits)

    assert inventory == select_semgrep_sources(
        _sources(*reversed(files)), None, ("c", "cpp"), limits
    )
    assert tuple(file.path for file in inventory.files) == ("a.cpp", "b.rb", "c.txt", "z.h")
    assert inventory.selected_paths == ("a.cpp", "z.h")


@pytest.mark.parametrize("path", ["/src/main.py", "src/../main.py", "src//main.py", "src\\main.py"])
def test_rejects_noncanonical_source_path(path: str) -> None:
    with pytest.raises(ValidationError, match="invalid_relative_path") as exc:
        SourceFile(path=path, size=1)

    assert path not in str(exc.value)


def test_rejects_noncanonical_source_root() -> None:
    with pytest.raises(ValueError, match=r"^invalid_relative_path$"):
        select_semgrep_sources([], "src/..", {"python"}, SourceLimits())


def test_rejects_negative_file_size_and_budget() -> None:
    with pytest.raises(ValidationError, match="greater than or equal to 0"):
        SourceFile(path="main.py", size=-1)
    with pytest.raises(ValidationError, match="greater than or equal to 0"):
        SourceLimits(max_total_bytes=-1)
