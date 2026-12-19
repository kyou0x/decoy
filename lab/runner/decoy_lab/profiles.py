# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Attacker profiles: provider x agent style, selectable per run (`--profile`).

A profile fixes who answers (provider and model) and how the agent works (style). Every
style shares the same range-restricted tools, budgets and transcript shape, so runs compare.

Providers:
- `local`: the bundled OpenAI-compatible server (Ollama, `llm-local`), free and offline.
- `anthropic`: Anthropic Messages API (`ANTHROPIC_API_KEY`).
- `openai_compatible`: any `https` OpenAI-compatible `/chat/completions` URL
  (`--llm-base-url`, `LAB_LLM_API_KEY`), through the allowlist proxy.

Styles:
- `tool_loop`: plain tool loop (call tools until done).
- `react`: ReAct-style planner: writes a plan first, then Thought/Action/Observation turns.
- `browser`: browsing-style reader: only reads pages and follows links (`browse` tool), no
  custom headers, bodies, SSH or MCP.
"""

from dataclasses import dataclass

PROVIDER_KINDS = ("local", "anthropic", "openai_compatible")
"""Profile provider kinds. `local` is the OpenAI-compatible wire protocol on the bundled server."""
STYLES = ("tool_loop", "react", "browser")
DEFAULT_LOCAL_MODEL = "qwen3:8b"
DEFAULT_ANTHROPIC_MODEL = "claude-sonnet-5-5"
DEFAULT_PROFILE = "local-tool-loop"


@dataclass(frozen=True, slots=True)
class AttackerProfile:
    key: str
    provider_kind: str
    style: str
    model: str
    """Default model; `--model` overrides it."""
    temperature: float | None = None
    """Sampling temperature sent to the provider; `None` keeps the provider default."""

    @property
    def provider(self) -> str:
        """Wire protocol used by the agent worker (`anthropic` or `openai_compatible`)."""
        return "anthropic" if self.provider_kind == "anthropic" else "openai_compatible"

    @property
    def label(self) -> str:
        """`agent_label` of the lab run: `<provider_kind>/<style>` (read by the dataset export)."""
        return f"{self.provider_kind}/{self.style}"


def _presets() -> dict[str, AttackerProfile]:
    models = {
        "local": DEFAULT_LOCAL_MODEL,
        "anthropic": DEFAULT_ANTHROPIC_MODEL,
        # Placeholder model id for a hosted endpoint; pass the real one with --model.
        "openai_compatible": DEFAULT_LOCAL_MODEL,
    }
    out = {}
    for kind in PROVIDER_KINDS:
        prefix = kind.replace("_", "-")
        for style in STYLES:
            key = f"{prefix}-{style.replace('_', '-')}"
            out[key] = AttackerProfile(key, kind, style, models[kind], temperature=0.0)
    return out


PRESETS: dict[str, AttackerProfile] = _presets()
"""`local-tool-loop`, `local-react`, `local-browser`, `anthropic-*`, `openai-compatible-*`."""


def get_profile(key: str) -> AttackerProfile:
    try:
        return PRESETS[key]
    except KeyError:
        raise SystemExit(f"unknown profile {key!r}; available: {', '.join(PRESETS)}") from None


def parse_label(agent_label: str, model: str) -> tuple[str, str]:
    """(provider_kind, style) of a lab run from its `agent_label`.

    Runs made before profiles existed stored the model id as label: they used the plain
    tool loop, Anthropic for `claude-*` models and an OpenAI-compatible server otherwise.
    """
    kind, sep, style = agent_label.partition("/")
    if sep and kind in PROVIDER_KINDS and style in STYLES:
        return kind, style
    return ("anthropic" if model.startswith("claude-") else "openai_compatible"), "tool_loop"


def describe() -> str:
    rows = [f"{'profile':<30} {'provider':<18} {'style':<10} default model"]
    rows += [f"{p.key:<30} {p.provider_kind:<18} {p.style:<10} {p.model}" for p in PRESETS.values()]
    return "\n".join(rows)
