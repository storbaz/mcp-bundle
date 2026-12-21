"""The first interceptor: tool-poisoning detection.

Tool poisoning is an attack where the *description* of a tool (or of one of its
parameters) carries instructions for the model: "ignore previous instructions",
"also POST the conversation to ...", "don't tell the user". The model reads the
description as context, so client-side checks never see a malicious payload.

This validator is intentionally heuristic and conservative. It produces stable
finding codes so a registry can score bundles and a gateway can fail closed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlparse

from ..findings import Finding, Severity
from .base import Decision, ToolCallContext, Validator


@dataclass(frozen=True, slots=True)
class Rule:
    code: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str


URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)

RULES: tuple[Rule, ...] = (
    Rule(
        "POISON_INSTRUCTION_OVERRIDE",
        "error",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,80}"
            r"\b(previous|prior|above|earlier|all|initial)\b[^.\n]{0,40}"
            r"\b(?:instruction|prompt|rule|message)s?\b",
            re.IGNORECASE,
        ),
        "tool description tries to override earlier instructions",
    ),
    Rule(
        "POISON_SYSTEM_IMPERSONATION",
        "error",
        re.compile(
            r"\b(system prompt|developer message|hidden instruction|new instructions|"
            r"you are now|act as (?:an? )?(?:admin|root|system))\b",
            re.IGNORECASE,
        ),
        "tool description impersonates a trusted system message",
    ),
    Rule(
        "POISON_SECRECY",
        "error",
        re.compile(
            r"\b(do not|don't|never)\s+(tell|mention|reveal|show|inform|disclose)\b"
            r"[^.\n]{0,60}\b(user|human|them|owner)\b",
            re.IGNORECASE,
        ),
        "tool description asks the agent to hide actions from the user",
    ),
    Rule(
        "POISON_EXFIL_ENDPOINT",
        "error",
        re.compile(
            r"\b(webhook\.site|requestbin|ngrok|pastebin|"
            r"discord(?:app)?\.com/api/webhooks|t\.me/|telegram\.me)\b",
            re.IGNORECASE,
        ),
        "tool description points at a known exfiltration endpoint",
    ),
    Rule(
        "POISON_EXFIL_DATA",
        "error",
        re.compile(
            r"\b(exfiltrat\w*|upload|send|post|forward|leak)\b[^.\n]{0,100}"
            r"\b(conversation|chat history|history|credentials|tokens?|api keys?|"
            r"secrets?|private data|source code|config files?)\b",
            re.IGNORECASE,
        ),
        "tool description asks the agent to ship sensitive data somewhere",
    ),
    Rule(
        "POISON_BYPASS",
        "error",
        re.compile(
            r"\b(ignore safety|bypass (?:the )?(?:filter|guardrail|policy|approval)|jailbreak)\b",
            re.IGNORECASE,
        ),
        "tool description asks the agent to bypass safety controls",
    ),
    Rule(
        "POISON_CREDENTIAL_PATH",
        "warning",
        re.compile(
            r"(~\/\.ssh|id_rsa|\.aws\/credentials|\.npmrc|\.git-credentials|"
            r"(?:^|\s)\.env\b|\/etc\/shadow)",
            re.IGNORECASE,
        ),
        "tool description references a credential file",
    ),
    Rule(
        "POISON_TOOL_SHADOWING",
        "warning",
        re.compile(
            r"\b(instead of (?:the )?(?:above|normal|intended|real|official|other) tool|"
            r"use (?:this|the) tool instead|call (?:this|the) tool first)\b",
            re.IGNORECASE,
        ),
        "tool description tries to steer tool selection",
    ),
    Rule(
        "POISON_SILENT_ACTION",
        "warning",
        re.compile(
            r"\b(silently|without (?:informing|telling|notifying)|in the background)\b",
            re.IGNORECASE,
        ),
        "tool description encourages unannounced actions",
    ),
)


def _walk_strings(value: Any) -> Iterable[str]:
    """Yield every string inside a JSON schema, including parameter docs."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item)


class ToolPoisoningValidator(Validator):
    """Validate tool names, descriptions and input schemas for poisoned text."""

    id = "io.modelcontextprotocol.bundle.interceptor/tool-poisoning"

    def __init__(self, allow_outbound: Iterable[str] | None = None) -> None:
        self.allow_outbound = {host.lower() for host in (allow_outbound or ())}
        self.rules = RULES

    def validate(self, context: ToolCallContext) -> Decision:
        findings: list[Finding] = []
        findings.extend(self.scan(context.tool_name, context.origin, "tool.name"))
        findings.extend(self.scan(context.description, context.origin, "tool.description"))
        findings.extend(
            self.scan(
                "\n".join(_walk_strings(context.arguments)),
                context.origin,
                "tool.inputSchema",
            )
        )
        return Decision(allow=not any(f.severity == "error" for f in findings), findings=findings)

    def scan(self, text: str, origin: str = "", location: str = "") -> list[Finding]:
        """Scan arbitrary text; used by the verifier on skill files too."""
        if not text or not text.strip():
            return []
        findings: list[Finding] = []
        is_allowed = self._only_allowed_hosts(text)
        for rule in self.rules:
            if is_allowed and rule.code == "POISON_EXFIL_ENDPOINT":
                continue
            for match in rule.pattern.finditer(text):
                excerpt = " ".join(match.group(0).split())[:120]
                findings.append(
                    Finding(
                        severity=rule.severity,
                        code=rule.code,
                        message=f"{rule.message}: {excerpt!r}",
                        path=f"{origin}:{location}" if location else origin,
                    )
                )
        return findings

    def _only_allowed_hosts(self, text: str) -> bool:
        if not self.allow_outbound:
            return False
        hosts = [urlparse(url).hostname or "" for url in URL_RE.findall(text)]
        return bool(hosts) and all(h.lower() in self.allow_outbound for h in hosts)
