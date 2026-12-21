"""A second, tiny mutator: redact credentials before they enter agent context.

Included because it is the simplest concrete example of the Interceptors WG
"mutator" primitive, and because it is useful when inspecting a bundle whose
skill files may contain example secrets.
"""

from __future__ import annotations

import re

from .base import Mutator

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("BEARER", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{12,}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    ),
)


class PiiRedactionMutator(Mutator):
    id = "io.modelcontextprotocol.bundle.interceptor/pii-redaction"

    def transform(self, payload: str) -> str:
        for label, pattern in PATTERNS:
            payload = pattern.sub(f"[REDACTED:{label}]", payload)
        return payload
