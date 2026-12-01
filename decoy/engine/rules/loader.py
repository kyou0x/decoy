"""Load built-in rule YAML files and merge workspace overrides."""

from collections.abc import Iterable
from functools import cache
from pathlib import Path

import yaml

from decoy.db.enums import RuleScope, Severity
from decoy.db.models import DetectionRule
from decoy.engine.rules.dsl import ActiveRule, parse_window
from decoy.engine.types import RuleDefinition, RuleSpec

BUILTIN_DIR = Path(__file__).with_name("builtin")


@cache
def load_builtin_rules(directory: Path = BUILTIN_DIR) -> tuple[RuleSpec, ...]:
    specs: list[RuleSpec] = []
    for path in sorted(directory.glob("*.yaml")):
        with path.open() as fh:
            spec = RuleSpec.model_validate(yaml.safe_load(fh))
        parse_window(spec.window)
        specs.append(spec)
    keys = [s.key for s in specs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate built-in rule keys")
    return tuple(specs)


def spec_from_row(row: DetectionRule) -> RuleSpec:
    definition = RuleDefinition.model_validate(row.definition)
    return RuleSpec(
        key=row.key,
        name=row.name,
        description=row.description or "",
        severity=Severity(row.severity),
        techniques=list(row.techniques or []),
        scope=RuleScope(row.scope),
        when=definition.when,
        threshold=definition.threshold,
        window=definition.window,
    )


def effective_rules(rows: Iterable[DetectionRule]) -> list[ActiveRule]:
    """Built-in rows (workspace_id NULL) overridden by workspace rows with the same key; enabled only."""
    by_key: dict[str, DetectionRule] = {}
    for row in sorted(rows, key=lambda r: r.workspace_id is not None):
        by_key[row.key] = row
    out: list[ActiveRule] = []
    for row in by_key.values():
        if not row.enabled:
            continue
        try:
            out.append(ActiveRule(spec_from_row(row), row.id))
        except ValueError:
            continue
    return out


def builtin_active_rules() -> list[ActiveRule]:
    """Built-ins straight from YAML (no DB), for tests and fallback."""
    return [ActiveRule(spec) for spec in load_builtin_rules()]
