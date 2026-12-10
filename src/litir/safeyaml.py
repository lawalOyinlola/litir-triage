"""The one YAML loader for files Litir reads: rules, bands and the watchlist (D-138)."""

from pathlib import Path

import yaml


class _SafeUniqueLoader(yaml.SafeLoader):
    """SafeLoader that also refuses a repeated key.

    Plain safe_load keeps the last of two `weight:` lines without a word, so a reviewer can read
    one value while the engine uses another. Being a SafeLoader, it still refuses Python tags.
    """

    def construct_mapping(self, node, deep=False):
        self._check_unique(node, set())
        return super().construct_mapping(node, deep=deep)

    def _check_unique(self, node, visiting: set[int]) -> None:
        # Before super() expands "<<": after that, the merged keys arrive in one flat list, and a
        # key repeated inside a merged mapping can no longer be told from an override.
        if id(node) in visiting:
            return
        visiting.add(id(node))
        seen, merged = set(), False
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                if merged:  # a second "<<" is a repeated key too; one "<<" takes a list
                    raise yaml.constructor.ConstructorError(
                        None, None, "duplicate key '<<'", key_node.start_mark
                    )
                merged = True
                # "<<" merges a mapping, or a list of them. Check inside each; its keys may still
                # be overridden by this mapping's own keys, as YAML allows.
                operands = (
                    value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
                )
                for operand in operands:
                    if isinstance(operand, yaml.MappingNode):
                        self._check_unique(operand, visiting)
                continue
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)


def read_yaml(path: Path) -> object:
    with path.open(encoding="utf-8") as handle:
        return yaml.load(handle, Loader=_SafeUniqueLoader)  # a SafeLoader, never the full loader
