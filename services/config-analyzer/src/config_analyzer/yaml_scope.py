from dataclasses import dataclass
from typing import Literal

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode

type YAMLReason = Literal["not_kubernetes", "yaml_uncertain", "yaml_invalid", "yaml_limit"]


@dataclass(frozen=True)
class YAMLClassification:
    has_manifest: bool
    reason: YAMLReason | None


class _LimitError(ValueError):
    pass


class _UncertainError(ValueError):
    pass


class _Loader(yaml.SafeLoader):
    depth = 0
    nodes = 0

    def compose_node(self, parent: Node | None, index: int) -> Node | None:
        self.nodes += 1
        if self.nodes > 50_000 or self.depth >= 64:
            raise _LimitError
        if self.check_event(AliasEvent) or getattr(self.peek_event(), "tag", None) is not None:
            raise _UncertainError
        self.depth += 1
        node = super().compose_node(parent, index)
        self.depth -= 1
        if node is None or not node.tag.startswith("tag:yaml.org,2002:"):
            raise _UncertainError
        if isinstance(node, MappingNode):
            seen: set[str] = set()
            for key, _ in node.value:
                if not isinstance(key, ScalarNode) or key.value in seen or key.value == "<<":
                    raise _UncertainError
                seen.add(key.value)
        return node


def _document(node: Node) -> Literal["manifest", "ordinary", "uncertain", "empty"]:
    if isinstance(node, ScalarNode) and node.tag == "tag:yaml.org,2002:null":
        return "empty"
    if not isinstance(node, MappingNode):
        return "ordinary"
    fields = {key.value: value for key, value in node.value}
    if not {"apiVersion", "kind"} & fields.keys():
        return "ordinary"
    for field in ("apiVersion", "kind"):
        value = fields.get(field)
        if (
            not isinstance(value, ScalarNode)
            or value.tag != "tag:yaml.org,2002:str"
            or not value.value.strip()
        ):
            return "uncertain"
    return "manifest"


def classify_yaml(content: bytes) -> YAMLClassification:
    """Compose bounded syntax trees without constructing YAML objects."""
    if len(content) > 2 * 1024**2:
        return YAMLClassification(False, "yaml_limit")
    kinds: set[str] = set()
    reason: YAMLReason | None = None
    try:
        for index, node in enumerate(yaml.compose_all(content, Loader=_Loader)):
            if index >= 256:
                return YAMLClassification("manifest" in kinds, "yaml_limit")
            kinds.add(_document(node))
    except _LimitError:
        reason = "yaml_limit"
    except _UncertainError:
        reason = "yaml_uncertain"
    except yaml.YAMLError, UnicodeError, ValueError, OverflowError:
        reason = "yaml_invalid"
    found = "manifest" in kinds
    if reason is None:
        if "uncertain" in kinds or (found and "ordinary" in kinds):
            reason = "yaml_uncertain"
        elif not found:
            reason = "not_kubernetes"
    return YAMLClassification(found, reason)
