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
    load_raw,
    parse_manifest,
)


@dataclass(frozen=True, slots=True)
class Snapshot:
    manifest: BundleManifest
    tools: dict[str, str]
    servers: dict[str, tuple[str, str, tuple[str, ...], tuple[str, ...], str]]
    artifacts: dict[str, str]
    outbound: frozenset[str]


def snapshot(raw: dict[str, Any]) -> Snapshot:
    manifest = parse_manifest(raw)
    tools = {
        f"{server.id}.{tool.name}": tool.description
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

    validator = ToolPoisoningValidator(after.manifest.allow_outbound)

    for tool in sorted(set(after.tools) - set(before.tools)):
        report.add(
            Finding("warning", "RUG_TOOL_ADDED", f"new tool {tool!r} in v2", tool)
        )
        for finding in validator.scan(after.tools[tool], tool, "new description"):
            report.add(finding)
    for tool in sorted(set(before.tools) - set(after.tools)):
        report.add(Finding("info", "RUG_TOOL_REMOVED", f"tool {tool!r} removed", tool))

    for tool in sorted(set(before.tools) & set(after.tools)):
        if before.tools[tool] != after.tools[tool]:
            report.add(
                Finding(
                    "warning",
                    "RUG_DESCRIPTION_CHANGED",
                    f"description of {tool!r} changed",
                    tool,
                )
            )
            for finding in validator.scan(after.tools[tool], tool, "new description"):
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
        elif previous and digest and previous != digest:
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
    if old.get("signatures") and not new.get("signatures"):
        report.add(
            Finding("warning", "RUG_SIGNATURE_REMOVED", "bundle is no longer signed")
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
