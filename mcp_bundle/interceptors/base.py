"""Minimal protocol for MCP interceptors (validator + mutator)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from ..findings import Finding


@dataclass(slots=True)
class ToolCallContext:
    """The part of a tool call that a validator/mutator sees."""

    tool_name: str
    description: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    origin: str = ""  # bundle id, server id, or 'runtime'


@dataclass(slots=True)
class Decision:
    allow: bool
    findings: list[Finding] = field(default_factory=list)

    @property
    def reason(self) -> str:
        return "; ".join(f.message for f in self.findings) if self.findings else "ok"


@runtime_checkable
class Validator(Protocol):
    id: str

    def validate(self, context: ToolCallContext) -> Decision: ...


@runtime_checkable
class Mutator(Protocol):
    id: str

    def transform(self, payload: str) -> str: ...
