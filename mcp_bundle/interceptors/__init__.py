"""Interceptors aligned with the MCP Interceptors WG primitive.

Validators inspect and return a pass/fail decision; mutators transform a
context payload. Both are plain Python objects so they can run in-process,
as a sidecar, or behind a remote service later on.
"""

from .base import Decision, Mutator, ToolCallContext, Validator
from .poisoning import ToolPoisoningValidator
from .redaction import PiiRedactionMutator

__all__ = [
    "Decision",
    "ToolCallContext",
    "Validator",
    "Mutator",
    "ToolPoisoningValidator",
    "PiiRedactionMutator",
]
