from pathlib import Path

import pytest
from pydantic import ValidationError

from config_analyzer.models import ConfigScanLimits, ConfigScanPlan, ConfigSourceFile
from config_analyzer.scope import ScanBudgetExceededError, build_scan_plan, refine_scan_plan
from config_analyzer.terraform_scope import check_terraform_modules
from config_analyzer.yaml_scope import classify_yaml

INPUTS = Path(__file__).parent / "fixtures/trivy/inputs"
LIMITS = ConfigScanLimits()


def inventory(contents: dict[str, bytes]) -> list[ConfigSourceFile]:
    return [ConfigSourceFile(path=p, size=len(data)) for p, data in contents.items()]


def inspect(contents: dict[str, bytes], root: str | None = None) -> ConfigScanPlan:
    plan = build_scan_plan(inventory(contents), root, LIMITS)
    return refine_scan_plan(plan, {path: contents[path] for path in plan.materialization_paths})


def test_nested_root_preserves_layout_and_separates_context() -> None:
    root = "apps/api"
    targets = ["Dockerfile", "deploy.yml", "main.tf", "modules/store/bucket.tf.json"]
    context = ["env.auto.tfvars.json", "modules/store/policy.tftpl", "prod.tfvars"]
    paths = [f"{root}/{name}" for name in targets + context]
    files = inventory(dict.fromkeys([*paths, "apps/api2/main.tf", "apps/api/README.md"], b""))
    plan = build_scan_plan(reversed(files), root, LIMITS)
    assert [file.path for file in plan.targets] == paths[:4]
    assert [file.path for file in plan.context] == paths[4:]
    assert plan.materialization_paths == tuple(sorted(paths))
    assert not plan.skips


@pytest.mark.parametrize("path", ["", "/a", "a/../b", "a//b", "a/./b", "a\\b", "C:/b", "a\x00"])
def test_invalid_inventory_paths_and_roots_are_rejected(path: str) -> None:
    with pytest.raises(ValidationError):
        ConfigSourceFile(path=path, size=0)
    with pytest.raises(ValueError, match="invalid_relative_path"):
        build_scan_plan([], path, LIMITS)


def test_large_module_file_is_skipped_and_module_is_missing() -> None:
    contents = {"main.tf": b'module "m" { source = "./m" }', "m/main.tf": b" " * 51}
    plan = build_scan_plan(inventory(contents), None, ConfigScanLimits(max_file_bytes=50))
    assert plan.materialization_paths == ("main.tf",)
    refined = refine_scan_plan(plan, {"main.tf": contents["main.tf"]})
    assert {(s.path, s.reason) for s in refined.skips} == {
        ("m/main.tf", "file_too_large"),
        ("main.tf", "module_missing"),
    }


def test_total_limits_include_context_and_refuse_the_whole_plan() -> None:
    files = inventory({"main.tf": b" ", "data.tpl": b"  "})
    exact = ConfigScanLimits(max_files=2, max_total_bytes=3)
    assert len(build_scan_plan(files, None, exact).materialization_paths) == 2
    for order in (files, files[::-1]):
        with pytest.raises(ScanBudgetExceededError, match="max_total_bytes"):
            build_scan_plan(order, None, ConfigScanLimits(max_total_bytes=2))
        with pytest.raises(ScanBudgetExceededError, match="max_files"):
            build_scan_plan(order, None, ConfigScanLimits(max_files=1))


def test_duplicate_paths_and_materialization_mismatch_are_rejected() -> None:
    files = inventory({"main.tf": b" "})
    with pytest.raises(ValueError, match="duplicate_path"):
        build_scan_plan(files * 2, None, LIMITS)
    plan = build_scan_plan(files, None, LIMITS)
    for contents in ({}, {"main.tf": b""}, {"main.tf": b" ", "extra": b""}):
        with pytest.raises(ValueError, match="materialization_mismatch"):
            refine_scan_plan(plan, contents)


def test_yaml_fixtures_distinguish_manifests_plain_and_damaged_documents() -> None:
    paths = ["plain/settings.yaml", "broken-yaml/pod.yaml", "multi/pods.yaml"]
    plan = inspect({path: (INPUTS / path).read_bytes() for path in paths})
    assert [file.path for file in plan.targets] == ["multi/pods.yaml"]
    assert {s.path: s.reason for s in plan.skips} == {
        "plain/settings.yaml": "not_kubernetes",
        "broken-yaml/pod.yaml": "yaml_invalid",
    }


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"kind: Pod", "yaml_uncertain"),
        (b"kind: Pod\nkind: Service", "yaml_uncertain"),
        (b"nested: {apiVersion: v1, kind: Pod}", "not_kubernetes"),
        (b"&a [*a]", "yaml_uncertain"),
        (b"!!python/object:example {}", "yaml_uncertain"),
        (b"[" * 80 + b"]" * 80, "yaml_limit"),
        (b"---\n" * 257, "yaml_limit"),
        (b" " * (2 * 1024**2 + 1), "yaml_limit"),
        (b"\xff", "yaml_invalid"),
    ],
    ids=["partial", "duplicate", "nested", "alias", "tag", "depth", "docs", "bytes", "encoding"],
)
def test_yaml_classification_is_bounded_and_conservative(content: bytes, reason: str) -> None:
    result = classify_yaml(content)
    assert not result.has_manifest
    assert result.reason == reason


def test_mixed_and_partially_broken_streams_preserve_known_manifest() -> None:
    manifest = b"apiVersion: v1\nkind: Pod\n"
    plan = inspect(
        {
            "mixed.yml": b"name: value\n---\n" + manifest,
            "broken.yml": manifest + b"---\nmetadata: [",
        }
    )
    assert len(plan.targets) == 2
    assert {s.reason for s in plan.skips} == {"yaml_uncertain", "yaml_invalid"}


def test_terraform_fixtures_distinguish_cases_with_identical_trivy_reports() -> None:
    files = {p.relative_to(INPUTS).as_posix(): p.read_bytes() for p in INPUTS.rglob("*.tf")}
    plan = inspect(files)
    assert {s.path: s.reason for s in plan.skips} == {
        "remote/main.tf": "module_external",
        "broken-tf/main.tf": "terraform_invalid",
    }
    assert "local/modules/store/main.tf" in plan.materialization_paths


def test_nested_json_module_resolves_sibling_but_cannot_leave_target() -> None:
    files = {
        "app/env/main.tf.json": b'{"module":{"a":{"source":"../shared"}}}',
        "app/shared/main.tf": b'module "m" { source = "../../app2" }',
        "app2/main.tf": b"",
    }
    plan = inspect(files, "app")
    assert [(s.path, s.reason) for s in plan.skips] == [
        ("app/shared/main.tf", "module_outside_target")
    ]


def test_only_real_module_attributes_are_checked_without_disclosing_sources() -> None:
    contents = {
        "main.tf": b"""
# module "ignored" { source = "/outside" }
locals {
  example = <<EOF_TEXT
module "fake" { source = "./absent" }
EOF_TEXT
}
module "dynamic" { source = "./${var.name}" }
module "ext" { source = "registry.example.invalid/private/project/provider" }
"""
    }
    plan = build_scan_plan(inventory(contents), None, LIMITS)
    issues = check_terraform_modules(plan, contents)
    assert {s.reason for s in issues} == {"module_external", "module_unknown"}
    assert "private" not in repr(issues)


@pytest.mark.parametrize(
    ("name", "data", "reason"),
    [
        ("a.tf", b'module "x" { source = var.name }', "module_unknown"),
        ("a.tf", b'module "x" {}', "module_unknown"),
        ("a.tf", b'module "x" { source = "/tmp" }', "module_outside_target"),
        ("a.tf.json", b'{"module": {}, "module": {}}', "terraform_invalid"),
        ("a.tf.json", b'{"module":[{"x":[{"source":"./missing"}]}]}', "module_missing"),
    ],
)
def test_unresolved_sources_are_explicit(name: str, data: bytes, reason: str) -> None:
    assert [s.reason for s in inspect({name: data}).skips] == [reason]


def test_plan_rejects_outside_context_and_file_directory_collisions() -> None:
    with pytest.raises(ValidationError, match="path_not_in_target"):
        ConfigScanPlan(
            root="app",
            targets=(),
            context=(ConfigSourceFile(path="app2/data.tpl", size=1),),
            skips=(),
        )
    with pytest.raises(ValidationError, match="file_directory_conflict"):
        build_scan_plan(inventory({"Dockerfile": b"", "Dockerfile/main.tf": b""}), None, LIMITS)


def test_context_is_not_selected_without_a_terraform_target() -> None:
    plan = build_scan_plan(
        inventory({"main.tf": b"   ", "data.tpl": b" ", "Dockerfile.dev": b""}),
        None,
        ConfigScanLimits(max_file_bytes=2),
    )
    assert not plan.materialization_paths
    assert [(s.path, s.reason) for s in plan.skips] == [("main.tf", "file_too_large")]
