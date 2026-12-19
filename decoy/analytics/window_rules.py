# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Window rules: the rules DSL (`decoy.engine.rules.dsl`) over per-host telemetry
aggregates of one detector window instead of decoy events.

One rule per YAML file:

```yaml
key: dns-tunneling
name: DNS tunneling
severity: high
techniques: [T1071.004]
when:
  all:
    - {field: metrics.dns_unique_subdomains, op: gte, value: 100}
    - {field: metrics.dns_label_entropy_mean, op: gte, value: 3.5}
```

Fields: `metrics.<name>` (`decoy.analytics.metrics.METRICS`), `host` (address, for `cidr`),
`hostname`, `top_apex`. Built-in rules live in `decoy/analytics/rules/`; files in
`DECOY__DETECTOR_RULES_DIR` add rules or replace a built-in one with the same key.
"""

from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field

from decoy import config
from decoy.analytics.metrics import METRICS
from decoy.analytics.types import ExplanationItem, HostWindow
from decoy.db.enums import Severity
from decoy.engine.rules.dsl import evaluate, resolve, validate_condition
from decoy.engine.types import (
    AllCondition,
    AnyCondition,
    FieldCondition,
    NotCondition,
    RuleCondition,
    RuleOp,
)
from decoy.schemas import Schema

BUILTIN_DIR = Path(__file__).parent / "rules"
PLAIN_FIELDS = frozenset({"host", "hostname", "top_apex"})


class WindowRule(Schema):
    key: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,63}$")
    name: str = Field(max_length=255)
    description: str = ""
    severity: Severity
    techniques: list[str] = Field(default_factory=list)
    when: RuleCondition


def _fields(cond: RuleCondition) -> Iterator[FieldCondition]:
    match cond:
        case FieldCondition():
            yield cond
        case AllCondition():
            for c in cond.all:
                yield from _fields(c)
        case AnyCondition():
            for c in cond.any:
                yield from _fields(c)
        case NotCondition():
            yield from _fields(cond.not_)


def validate_rule(rule: WindowRule) -> None:
    """DSL bounds plus known fields only (a typo would silently never match)."""
    validate_condition(rule.when)
    for f in _fields(rule.when):
        if f.field in PLAIN_FIELDS:
            continue
        prefix, _, name = f.field.partition(".")
        if prefix != "metrics" or name not in METRICS:
            raise ValueError(f"rule {rule.key}: unknown field {f.field!r}")


def parse_rule(raw: Any, source: str = "") -> WindowRule:
    rule = WindowRule.model_validate(raw)
    try:
        validate_rule(rule)
    except ValueError as exc:
        raise ValueError(f"{source or rule.key}: {exc}") from exc
    return rule


def load_rules(*dirs: Path) -> list[WindowRule]:
    """Rules of `dirs` in order (a later file replaces an earlier one with the same key),
    sorted by key."""
    by_key: dict[str, WindowRule] = {}
    for d in dirs:
        for path in sorted(d.glob("*.yaml")):
            rule = parse_rule(yaml.safe_load(path.read_text(encoding="utf-8")), str(path))
            by_key[rule.key] = rule
    return [by_key[k] for k in sorted(by_key)]


@cache
def active_rules() -> tuple[WindowRule, ...]:
    dirs = [BUILTIN_DIR]
    if config.DECOY__DETECTOR_RULES_DIR:
        dirs.append(Path(config.DECOY__DETECTOR_RULES_DIR))
    return tuple(load_rules(*dirs))


def context(w: HostWindow) -> dict[str, Any]:
    return {"host": w.host_ip, "hostname": w.hostname, "top_apex": w.top_apex, "metrics": w.metrics}


def explain(rule: WindowRule, ctx: dict[str, Any]) -> list[ExplanationItem]:
    """The metric comparisons of the rule with the host's values."""
    items: list[ExplanationItem] = []
    seen: set[str] = set()
    for f in _fields(rule.when):
        if not f.field.startswith("metrics.") or f.field in seen:
            continue
        seen.add(f.field)
        actual = resolve(ctx, f.field)
        value = float(actual) if isinstance(actual, int | float) else 0.0
        expected = float(f.value) if isinstance(f.value, int | float) else None
        op = {RuleOp.GTE: ">=", RuleOp.LTE: "<="}.get(f.op, f.op.value)
        name = f.field.removeprefix("metrics.")
        items.append(
            ExplanationItem(
                feature=name,
                value=value,
                expected=expected,
                detail=f"{METRICS.get(name, name)} {value:g} {op} {f.value}",
            )
        )
    return items


def match(rules: tuple[WindowRule, ...] | list[WindowRule], w: HostWindow) -> list[WindowRule]:
    ctx = context(w)
    return [r for r in rules if evaluate(r.when, ctx)]
