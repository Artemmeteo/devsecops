import json
from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath

import tree_sitter_hcl
from tree_sitter import Language, Node, Parser

from config_analyzer.models import ConfigScanPlan, ConfigSkip, SkipReason, relative_path


def is_terraform(path: str) -> bool:
    return path.endswith((".tf", ".tf.json"))


def _children(node: Node, kind: str) -> Iterator[Node]:
    return (child for child in node.named_children if child.type == kind)


def _hcl_sources(content: bytes, parser: Parser) -> Iterator[object]:
    content.decode("utf-8")
    root = parser.parse(content).root_node
    if root.has_error:
        raise ValueError("invalid_hcl")
    for body in _children(root, "body"):
        for block in _children(body, "block"):
            if block.named_children[0].text != b"module":
                continue
            expressions = [
                expr
                for inner in _children(block, "body")
                for attr in _children(inner, "attribute")
                if attr.named_children[0].text == b"source"
                for expr in _children(attr, "expression")
            ]
            if len(expressions) != 1:
                yield None
                continue
            raw = expressions[0].text
            if raw is None or not raw.startswith(b'"'):
                yield None
                continue
            try:
                literal = json.loads(raw)
            except ValueError:
                yield None
            else:
                yield literal


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate_key")
    return result


def _json_sources(content: bytes) -> Iterator[object]:
    document = json.loads(content.decode("utf-8"), object_pairs_hook=_unique_keys)
    if not isinstance(document, dict):
        raise TypeError("invalid_tf_json")
    groups = document.get("module", {})
    for group in groups if isinstance(groups, list) else [groups]:
        if not isinstance(group, dict):
            raise TypeError("invalid_module")
        for blocks in group.values():
            for block in blocks if isinstance(blocks, list) else [blocks]:
                yield block.get("source") if isinstance(block, dict) else None


def _resolve(
    source: object, parent: PurePosixPath, root: PurePosixPath, directories: set[PurePosixPath]
) -> SkipReason | None:
    if not isinstance(source, str) or not source or "${" in source or "%{" in source:
        return "module_unknown"
    if source.startswith(("/", "\\")) or source[1:2] == ":":
        return "module_outside_target"
    if not source.startswith(("./", "../")) and source not in {".", ".."}:
        return "module_external"
    if len(source) > 1024:
        return "module_unknown"
    directory = parent
    for part in source.split("/"):
        if part == "..":
            if directory == root:
                return "module_outside_target"
            directory = directory.parent
        elif part not in {"", "."}:
            try:
                relative_path(part)
            except ValueError:
                return "module_unknown"
            directory /= part
    if directory not in directories:
        return "module_missing"
    return None


def check_terraform_modules(
    plan: ConfigScanPlan, contents: Mapping[str, bytes]
) -> tuple[ConfigSkip, ...]:
    """Check literal sources against materialized Terraform files without filesystem access."""
    files = [file for file in plan.targets if is_terraform(file.path)]
    root = PurePosixPath(plan.root or ".")
    directories = {PurePosixPath(file.path).parent for file in files}
    if not files:
        return ()
    parser = Parser(Language(tree_sitter_hcl.language()))
    issues: set[ConfigSkip] = set()
    for file in files:
        content = contents.get(file.path)
        if content is None or len(content) != file.size:
            raise ValueError("materialization_mismatch")
        if file.size > 2 * 1024**2:
            issues.add(ConfigSkip(path=file.path, reason="terraform_limit"))
            continue
        sources = (
            _json_sources(content) if file.path.endswith(".json") else _hcl_sources(content, parser)
        )
        parent = PurePosixPath(file.path).parent
        try:
            for source in sources:
                reason = _resolve(source, parent, root, directories)
                if reason:
                    issues.add(ConfigSkip(path=file.path, reason=reason))
        except ValueError, TypeError, RecursionError:
            issues.add(ConfigSkip(path=file.path, reason="terraform_invalid"))
    return tuple(sorted(issues, key=lambda skip: (skip.path, skip.reason)))
