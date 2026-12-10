"""Load the YAML rules, run them on an email's signals, and turn the hits into a score (task 5).

The format is decided in D-138:

- A condition is a leaf (`field`, `op`, `value`) or `all`, `any` or `not` around other conditions.
- `field` must be in `signals.FIELDS` and `op` must be in `OPS`. There is no regex operator: a
  crafted email could make a bad pattern run for minutes (ReDoS).
- Rule files are read with a SafeLoader only, which also refuses a repeated key. The full loader
  can build any Python object from a tagged file, so a rule file could run code.
- Weights are 1 to 100. The score is their sum, capped at 100, and `rules/bands.yml` turns it into
  a label.

String operators are case sensitive; signals are already lower case where case does not matter.
"""

from pathlib import Path, PurePosixPath
from typing import Literal, Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    model_validator,
)

from litir.defang import defang
from litir.signals import FIELDS
from litir.verdict import RuleHit

OPS = ("equals", "in", "contains", "starts_with", "ends_with", "exists", "gt", "lt")
BANDS_FILE = "bands.yml"


class _Strict(BaseModel):
    # Lists, not tuples: YAML has no tuples, and strict mode would refuse a list for a tuple.
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class Leaf(_Strict):
    field: str
    op: Literal[OPS]
    value: StrictStr | StrictInt | StrictBool | list[StrictStr]

    @model_validator(mode="after")
    def _field_and_value_fit(self) -> Self:
        if self.field not in FIELDS:
            raise ValueError(f"unknown field {self.field!r}; known: {sorted(FIELDS)}")
        kind = FIELDS[self.field]
        want = {
            "exists": bool,
            "in": list,
            "gt": int,
            "lt": int,
            "contains": str,
            "starts_with": str,
            "ends_with": str,
            "equals": kind,
        }[self.op]
        # bool is a subclass of int, so check it apart: `gt: true` is a mistake, not 1.
        if not isinstance(self.value, want) or (want is int and isinstance(self.value, bool)):
            raise ValueError(f"{self.op!r} on {self.field!r} needs a {want.__name__} value")
        if self.op in ("gt", "lt") and kind is not int:
            raise ValueError(f"{self.op!r} needs a number field, and {self.field!r} is not one")
        return self


class All(_Strict):
    all: list["Condition"] = Field(min_length=1)


class Any(_Strict):
    any: list["Condition"] = Field(min_length=1)


class Not(_Strict):
    not_: "Condition" = Field(alias="not")


Condition = Leaf | All | Any | Not
for _model in (All, Any, Not):
    _model.model_rebuild()


class RuleTests(_Strict):
    # Paths from the repository root, inside `corpus/` only.
    fires: list[str] = Field(min_length=1)
    quiet: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _inside_corpus(self) -> Self:
        for path in self.fires + self.quiet:
            parts = PurePosixPath(path).parts
            if not parts or parts[0] != "corpus" or ".." in parts or path.startswith("/"):
                raise ValueError(f"test email {path!r} must be a path inside corpus/")
        return self


class Rule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    reason: str = Field(min_length=1)  # one sentence; the evidence is added after it
    weight: int = Field(ge=1, le=100)
    attack_technique: Literal["T1566", "T1566.001", "T1566.002"]
    when: Condition
    tests: RuleTests


class Bands(_Strict):
    clean: int
    suspicious: int
    phishing: int

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not 0 == self.clean < self.suspicious < self.phishing <= 100:
            raise ValueError("bands must be 0 = clean < suspicious < phishing <= 100")
        return self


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
        seen = set()
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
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


def _read(path: Path) -> object:
    with path.open(encoding="utf-8") as handle:
        return yaml.load(handle, Loader=_SafeUniqueLoader)  # a SafeLoader, never the full loader


def load_rules(folder: Path) -> tuple[Rule, ...]:
    rules = []
    for path in sorted(folder.glob("*.yml")):
        if path.name == BANDS_FILE:
            continue
        rule = Rule.model_validate(_read(path))
        if rule.id != path.stem:
            raise ValueError(f"{path.name}: the id {rule.id!r} must match the file name")
        rules.append(rule)
    return tuple(rules)


def load_bands(folder: Path) -> Bands:
    return Bands.model_validate(_read(folder / BANDS_FILE))


def evaluate(rules: tuple[Rule, ...], signals: dict[str, object]) -> tuple[RuleHit, ...]:
    hits = []
    for rule in rules:
        evidence: list[str] = []
        if _matches(rule.when, signals, evidence):
            reason = rule.reason
            if evidence:  # still one sentence, as the data model asks
                reason = f"{reason.rstrip('.')} ({'; '.join(evidence)})."
            hits.append(
                RuleHit(
                    rule_id=rule.id,
                    name=rule.name,
                    weight=rule.weight,
                    reason=reason,
                    attack_technique=rule.attack_technique,
                )
            )
    return tuple(hits)


def score(hits: tuple[RuleHit, ...], bands: Bands) -> tuple[int, str]:
    total = min(100, sum(hit.weight for hit in hits))
    if total >= bands.phishing:
        return total, "phishing"
    if total >= bands.suspicious:
        return total, "suspicious"
    return total, "clean"


def _matches(condition: Condition, signals: dict[str, object], evidence: list[str]) -> bool:
    if isinstance(condition, All):
        before = len(evidence)
        if all(_matches(part, signals, evidence) for part in condition.all):
            return True
        del evidence[before:]  # a failed "all" names no evidence, even from its children that matched
        return False
    if isinstance(condition, Any):
        return any(_matches(part, signals, evidence) for part in condition.any)
    if isinstance(condition, Not):
        return not _matches(condition.not_, signals, [])  # a "not" match has no evidence to name
    actual = signals.get(condition.field)
    hit = _leaf(condition.op, actual, condition.value)
    if hit and actual is not None:
        shown = defang(actual) if isinstance(actual, str) else actual
        evidence.append(f"{condition.field} is {shown}")
    return hit


def _leaf(op: str, actual: object, value: object) -> bool:
    if op == "exists":
        return (actual is not None) == value
    if actual is None:
        return False
    if op == "equals":
        return actual == value
    if op == "in":
        return actual in value
    if op == "contains":
        return value in actual
    if op == "starts_with":
        return actual.startswith(value)
    if op == "ends_with":
        return actual.endswith(value)
    if op == "gt":
        return actual > value
    return actual < value  # "lt"
