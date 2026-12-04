from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Literal

from config_analyzer.models import (
    ConfigScanLimits,
    ConfigScanPlan,
    ConfigSkip,
    ConfigSourceFile,
    relative_path,
)
from config_analyzer.terraform_scope import check_terraform_modules, is_terraform
from config_analyzer.yaml_scope import classify_yaml

_YAML = (".yaml", ".yml")
_CONTEXT = (".tfvars", ".tfvars.json", ".tftpl", ".tpl", ".tmpl", ".template")
type Scanner = Literal["dockerfile", "kubernetes", "terraform"]


def scanner_for(path: str) -> Scanner | None:
    if PurePosixPath(path).name == "Dockerfile":
        return "dockerfile"
    if path.endswith(_YAML):
        return "kubernetes"
    if is_terraform(path):
        return "terraform"
    return None


class ScanBudgetExceededError(ValueError):
    """The entire selection was refused."""


def build_scan_plan(
    inventory: Iterable[ConfigSourceFile], root: str | None, limits: ConfigScanLimits
) -> ConfigScanPlan:
    prefix = "" if root is None else relative_path(root) + "/"
    files = sorted(
        (file for file in inventory if file.path.startswith(prefix)), key=lambda file: file.path
    )
    paths = {file.path for file in files}
    if len(paths) != len(files):
        raise ValueError("duplicate_path")
    has_terraform = any(
        is_terraform(file.path) and file.size <= limits.max_file_bytes for file in files
    )
    targets: list[ConfigSourceFile] = []
    context: list[ConfigSourceFile] = []
    skips: list[ConfigSkip] = []
    total = 0
    for file in files:
        if scanner_for(file.path) is not None:
            destination = targets
        elif has_terraform and file.path.endswith(_CONTEXT):
            destination = context
        else:
            continue
        if file.size > limits.max_file_bytes:
            skips.append(ConfigSkip(path=file.path, reason="file_too_large"))
            continue
        total += file.size
        if total > limits.max_total_bytes:
            raise ScanBudgetExceededError("max_total_bytes")
        if len(targets) + len(context) >= limits.max_files:
            raise ScanBudgetExceededError("max_files")
        destination.append(file)
    return ConfigScanPlan(
        root=root, targets=tuple(targets), context=tuple(context), skips=tuple(skips)
    )


def refine_scan_plan(plan: ConfigScanPlan, contents: Mapping[str, bytes]) -> ConfigScanPlan:
    """Inspect exactly the materialized selection, keyed by original project paths."""
    if set(contents) != set(plan.materialization_paths) or any(
        len(contents[file.path]) != file.size for file in (*plan.targets, *plan.context)
    ):
        raise ValueError("materialization_mismatch")

    targets: list[ConfigSourceFile] = []
    context = list(plan.context)
    skips = list(plan.skips)
    for file in plan.targets:
        if file.path.endswith(_YAML):
            result = classify_yaml(contents[file.path])
            if result.reason is not None:
                skips.append(ConfigSkip(path=file.path, reason=result.reason))
            if not result.has_manifest:
                context.append(file)
                continue
        data = contents[file.path]
        lines = data.count(b"\n") + int(bool(data) and not data.endswith(b"\n"))
        targets.append(ConfigSourceFile(path=file.path, size=file.size, line_count=lines))
    skips.extend(check_terraform_modules(plan, contents))
    return ConfigScanPlan(
        root=plan.root,
        targets=tuple(targets),
        context=tuple(sorted(context, key=lambda file: file.path)),
        skips=tuple(sorted(set(skips), key=lambda skip: (skip.path, skip.reason))),
    )
