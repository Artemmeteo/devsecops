import pytest

from supply_chain_analyzer.lockfiles import select_lockfiles


def test_selects_exact_lockfiles_and_manifest_from_a_mixed_monorepo() -> None:
    paths = [
        "api/uv.lock",
        "api/pyproject.toml",
        "poetry-app/poetry.lock",
        "poetry-app/pyproject.toml",
        "poetry-app/uv.toml",
        "poetry-app/.trivyignore",
        "native/Cargo.lock",
        "native/Cargo.toml",
        "ruby/Gemfile.lock",
        "ruby/Gemfile",
        "web/package-lock.json",
        "web/pnpm-lock.yaml",
        "web/pnpm-workspace.yaml",
        "web/.npmrc",
        "web/package.json",
        "web/yarn.lock",
        "web/bun.lockb",
        "go/go.sum",
    ]
    selected = select_lockfiles(reversed(paths))
    assert {item.path: item.package_type for item in selected if item.reason_code is None} == {
        "api/uv.lock": "uv",
        "poetry-app/poetry.lock": "poetry",
        "native/Cargo.lock": "cargo",
        "ruby/Gemfile.lock": "bundler",
        "web/package-lock.json": "npm",
        "web/pnpm-lock.yaml": "pnpm",
    }
    skipped = [item for item in selected if item.reason_code == "unsupported_format"]
    assert {item.path for item in skipped} == {"web/yarn.lock", "web/bun.lockb", "go/go.sum"}
    assert not any(item.materialization_paths for item in skipped)
    assert {path for item in selected for path in item.materialization_paths} == {
        "api/uv.lock",
        "poetry-app/poetry.lock",
        "poetry-app/pyproject.toml",
        "native/Cargo.lock",
        "ruby/Gemfile.lock",
        "web/package-lock.json",
        "web/pnpm-lock.yaml",
    }


def test_source_root_keeps_distinct_paths_and_only_the_matching_subtree() -> None:
    selected = select_lockfiles(
        [
            "apps/web/package-lock.json",
            "apps/web/package-lock.json",
            "apps/admin/package-lock.json",
            "apps-old/package-lock.json",
            "apps/python/poetry.lock",
            "other/python/pyproject.toml",
        ],
        source_root="apps",
    )
    assert [item.path for item in selected] == [
        "apps/admin/package-lock.json",
        "apps/python/poetry.lock",
        "apps/web/package-lock.json",
    ]
    assert all(not item.metadata_paths for item in selected)


@pytest.mark.parametrize("path", ["../package-lock.json", "/private/package-lock.json"])
def test_selection_rejects_non_project_paths_with_safe_error(path: str) -> None:
    with pytest.raises(ValueError, match=r"^invalid_lockfile_path$") as error:
        select_lockfiles([path])
    assert path not in repr(error.value)


def test_unrelated_files_do_not_count_towards_coverage() -> None:
    assert select_lockfiles(["package.json", ".trivyignore", "trivy.yaml", "file.lock"], ".") == ()
