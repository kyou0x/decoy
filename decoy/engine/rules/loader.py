# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Load built-in rule YAML files and merge workspace overrides."""

from collections.abc import Iterable
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import yaml

from decoy.db.enums import RuleScope, Severity
from decoy.db.models import DetectionRule
from decoy.engine.rules.dsl import ActiveRule, parse_window
from decoy.engine.types import RuleCondition, RuleDefinition, RuleException, RuleSpec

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


def active_exceptions(raw: Iterable[object], now: datetime) -> tuple[RuleCondition, ...]:
    """Conditions of the stored exceptions that have not expired; invalid entries are skipped."""
    out: list[RuleCondition] = []
    for item in raw:
        try:
            exc = RuleException.model_validate(item)
        except ValueError:
            continue
        if exc.expires_at is None or exc.expires_at > now:
            out.append(exc.when)
    return tuple(out)


def effective_rules(rows: Iterable[DetectionRule], now: datetime | None = None) -> list[ActiveRule]:
    """Enabled rules of one workspace.

    A workspace row with a built-in key overrides only `enabled`, `severity` and
    `exceptions`; the definition always comes from the built-in, so built-in updates apply.
    Workspace rows with other keys are custom rules.
    """
    now = now or datetime.now(UTC)
    rows = list(rows)
    builtins = {r.key: r for r in rows if r.workspace_id is None}
    by_key: dict[str, DetectionRule] = dict(builtins)
    by_key.update({r.key: r for r in rows if r.workspace_id is not None})
    out: list[ActiveRule] = []
    for key, row in by_key.items():
        if not row.enabled:
            continue
        base = builtins.get(key, row)
        try:
            spec = spec_from_row(base)
        except ValueError:
            continue
        if row is not base:
            spec = spec.model_copy(update={"severity": Severity(row.severity)})
        out.append(ActiveRule(spec, row.id, active_exceptions(row.exceptions or [], now)))
    return out


def builtin_active_rules() -> list[ActiveRule]:
    """Built-ins straight from YAML (no DB), for tests and fallback."""
    return [ActiveRule(spec) for spec in load_builtin_rules()]
