import ast
import hashlib
from pathlib import Path

from pydantic import JsonValue

from secret_scanner.infrastructure.extraction import candidates, features, public_rules, rules


def rule_artifacts() -> tuple[dict[str, JsonValue], dict[str, str]]:
    sources = {}
    regexes: list[JsonValue] = []
    checksums: dict[str, JsonValue] = {}
    for module in (candidates, features, rules, public_rules):
        source_path = Path(str(module.__file__))
        source = source_path.read_text(encoding="utf-8")
        sources[source_path.name] = source
        checksums[source_path.name] = hashlib.sha256(source_path.read_bytes()).hexdigest()
        for node in ast.walk(ast.parse(source)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                regexes.append(
                    {
                        "source": source_path.name,
                        "line": node.lineno,
                        "operation": node.func.attr,
                        "pattern": node.args[0].value,
                    }
                )
    return {
        "schema": "b0-rule-audit-1",
        "extractor_version": candidates.EXTRACTOR_VERSION,
        "rules_version": candidates.RULES_VERSION,
        "features_version": features.FEATURE_VERSION,
        "feature_order": list(features.FEATURE_ORDER),
        "bypass_allowlist": list(rules.BYPASS_ALLOWLIST),
        "bypass_validation": "cryptography.load_pem_private_key; no online validity check",
        "regex_origin": "in-repository Python sources and pinned Betterleaks subset",
        "external_rule_imports": True,
        "public_rules_sha256": public_rules.PUBLIC_RULES_SHA256,
        "public_rules": public_rules.PUBLIC_RULE_SET.model_dump(mode="json"),
        "regexes": regexes,
        "source_sha256": checksums,
    }, sources


def log_rule_artifacts() -> None:
    import mlflow

    catalog, sources = rule_artifacts()
    mlflow.log_dict(catalog, "rules/catalog.json")
    for name, source in sources.items():
        mlflow.log_text(source, "rules/source/" + name)
    mlflow.log_artifact(str(public_rules.PUBLIC_RULES_PATH), "rules")
    mlflow.log_artifact(
        str(public_rules.PUBLIC_RULES_PATH.with_name("Betterleaks-LICENSE")), "rules"
    )
