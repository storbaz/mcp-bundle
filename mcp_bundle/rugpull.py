"""Detect capability creep between two versions of the same bundle.

A rug pull in an agent ecosystem does not need to be malicious on day one:
v1 is clean and v2 silently adds a tool, a new outbound host or an inherited
credential. Comparing manifests before upgrading is the cheapest defence.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .findings import Finding, Report
from .interceptors.poisoning import ToolPoisoningValidator
from .manifest import (
    MANIFEST_FILE,
    BundleManifest,
    ManifestError,
    ToolDef,
    load_raw,
    parse_manifest,
)


@dataclass(frozen=True, slots=True)
class Snapshot:
    manifest: BundleManifest
    tools: dict[str, ToolDef]
    servers: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...], str]]
    artifacts: dict[str, str]
    outbound: frozenset[str]


def snapshot(raw: dict[str, Any]) -> Snapshot:
    manifest = parse_manifest(raw)
    tools = {
        f"{server.id}.{tool.name}": tool
        for server in manifest.servers
        for tool in server.tools
    }
    servers = {
        server.id: (
            server.transport,
            server.command,
            tuple(server.args),
            tuple(server.env),
            server.url,
        )
        for server in manifest.servers
    }
    artifacts = {artifact.id: artifact.sha256 for artifact in manifest.artifacts}
    return Snapshot(
        manifest=manifest,
        tools=tools,
        servers=servers,
        artifacts=artifacts,
        outbound=frozenset(host.lower() for host in manifest.allow_outbound),
    )


def _is_signed(raw: dict[str, Any]) -> bool:
    """A sha256-pin does not count: it says nothing about who published the bundle."""
    return bool(_signing_algorithms(raw))


def _signing_algorithms(raw: dict[str, Any]) -> set[str]:
    return {
        str(s["algorithm"])
        for s in raw.get("signatures") or []
        if isinstance(s, dict) and s.get("algorithm") in {"ed25519", "hmac-sha256"}
    }


def _publisher_keys(raw: dict[str, Any]) -> set[str]:
    return {
        str(s.get("publicKey", "")).lower().strip()
        for s in raw.get("signatures") or []
        if isinstance(s, dict) and s.get("algorithm") == "ed25519"
    }


def _load(root: Path) -> dict[str, Any]:
    return load_raw(root)


def compare_raw(old: dict[str, Any], new: dict[str, Any]) -> Report:
    """Compare two raw manifests and return the capability delta."""
    report = Report([])
    try:
        before, after = snapshot(old), snapshot(new)
    except ManifestError as exc:
        report.add(Finding("error", "RUG_MANIFEST_INVALID", str(exc)))
        return report

    for error in after.manifest.validate():
        report.add(Finding("error", "RUG_MANIFEST_INVALID", error))

    validator = ToolPoisoningValidator(after.manifest.allow_outbound)

    for tool in sorted(set(after.tools) - set(before.tools)):
        report.add(
            Finding("warning", "RUG_TOOL_ADDED", f"new tool {tool!r} in v2", tool)
        )
        for finding in validator.scan(after.tools[tool].description, tool, "new description"):
            report.add(finding)
    for tool in sorted(set(before.tools) - set(after.tools)):
        report.add(Finding("info", "RUG_TOOL_REMOVED", f"tool {tool!r} removed", tool))

    for tool in sorted(set(before.tools) & set(after.tools)):
        old_tool, new_tool = before.tools[tool], after.tools[tool]
        if old_tool.input_schema != new_tool.input_schema:
            report.add(
                Finding("warning", "RUG_SCHEMA_CHANGED", f"input schema of {tool!r} changed", tool)
            )
        if old_tool.read_only_hint != new_tool.read_only_hint:
            report.add(
                Finding("warning", "RUG_READ_ONLY_CHANGED", f"readOnlyHint of {tool!r} changed", tool)
            )
        if old_tool.description != new_tool.description:
            report.add(
                Finding(
                    "warning",
                    "RUG_DESCRIPTION_CHANGED",
                    f"description of {tool!r} changed",
                    tool,
                )
            )
            for finding in validator.scan(new_tool.description, tool, "new description"):
                report.add(finding)

    for host in sorted(after.outbound - before.outbound):
        report.add(
            Finding("warning", "RUG_OUTBOUND_ADDED", f"new outbound host {host!r}")
        )
    for host in sorted(before.outbound - after.outbound):
        report.add(Finding("info", "RUG_OUTBOUND_REMOVED", f"host {host!r} removed"))

    for server_id, config in after.servers.items():
        previous = before.servers.get(server_id)
        if previous is None:
            report.add(
                Finding("warning", "RUG_SERVER_ADDED", f"new server {server_id!r}", server_id)
            )
            continue
        if config[:2] + (config[4],) != previous[:2] + (previous[4],):
            report.add(
                Finding(
                    "error",
                    "RUG_COMMAND_CHANGED",
                    "transport, command or url changed",
                    server_id,
                )
            )
        if config[2] != previous[2]:
            report.add(
                Finding(
                    "warning",
                    "RUG_ARGS_CHANGED",
                    f"arguments changed: {list(previous[2])} -> {list(config[2])}",
                    server_id,
                )
            )
        if config[2] != previous[2] and any(
            fnmatch.fnmatchcase(arg, "*sh*") or "|" in arg or ";" in arg for arg in config[2]
        ):
            report.add(
                Finding(
                    "error",
                    "RUG_COMMAND_CHANGED",
                    "shell-like argument added",
                    server_id,
                )
            )
        for env_name in sorted(set(config[3]) - set(previous[3])):
            report.add(
                Finding(
                    "warning",
                    "RUG_ENV_ADDED",
                    f"server now inherits {env_name!r}",
                    server_id,
                )
            )
    for server_id in sorted(set(before.servers) - set(after.servers)):
        report.add(
            Finding("info", "RUG_SERVER_REMOVED", f"server {server_id!r} removed", server_id)
        )

    for artifact_id, digest in after.artifacts.items():
        previous = before.artifacts.get(artifact_id)
        if previous is None:
            report.add(
                Finding(
                    "warning", "RUG_ARTIFACT_ADDED", f"new artifact {artifact_id!r}", artifact_id
                )
            )
        elif previous != digest:
            report.add(
                Finding(
                    "warning",
                    "RUG_ARTIFACT_CHANGED",
                    f"content of {artifact_id!r} changed",
                    artifact_id,
                )
            )
    for artifact_id in sorted(set(before.artifacts) - set(after.artifacts)):
        report.add(
            Finding(
                "info", "RUG_ARTIFACT_REMOVED", f"artifact {artifact_id!r} removed", artifact_id
            )
        )

    if before.manifest.version != after.manifest.version:
        report.add(
            Finding(
                "info",
                "RUG_VERSION_CHANGED",
                f"{before.manifest.version} -> {after.manifest.version}",
            )
        )
    if _is_signed(old) and not _is_signed(new):
        report.add(
            Finding("warning", "RUG_SIGNATURE_REMOVED", "bundle is no longer signed")
        )
    elif _publisher_keys(old) and _publisher_keys(old) != _publisher_keys(new):
        report.add(
            Finding("warning", "RUG_SIGNER_CHANGED", "bundle is signed with a different key")
        )
    elif _signing_algorithms(old) - _signing_algorithms(new):
        report.add(
            Finding(
                "warning", "RUG_SIGNER_CHANGED", "bundle is signed with a different algorithm"
            )
        )
    return report


def compare_bundles(old_root: Path, new_root: Path) -> Report:
    """Compare two bundle directories on disk."""
    report = Report([])
    try:
        old = _load(old_root)
        new = _load(new_root)
    except ManifestError as exc:
        report.add(Finding("error", "RUG_MANIFEST_INVALID", str(exc)))
        return report
    return compare_raw(old, new)
