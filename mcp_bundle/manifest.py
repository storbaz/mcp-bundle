"""Bundle manifest: parsing, canonical serialization and integrity helpers.

The manifest is one JSON document (``bundle.json``). It deliberately stays out
of the Skills content format and the Registry catalogue schema: it only defines
the *installable unit* that joins them.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import FORMAT

MANIFEST_FILE = "bundle.json"
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")


class ManifestError(ValueError):
    """Raised when the manifest is missing required fields or has bad types."""


@dataclass(slots=True)
class Artifact:
    id: str
    path: str
    sha256: str = ""
    kind: str = "file"
    description: str = ""


@dataclass(slots=True)
class ToolDef:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    read_only_hint: bool = False


@dataclass(slots=True)
class ServerDef:
    id: str
    transport: str = "stdio"
    command: str = ""
    args: list[str] = field(default_factory=list)
    url: str = ""
    env: list[str] = field(default_factory=list)
    tools: list[ToolDef] = field(default_factory=list)


@dataclass(slots=True)
class BundleManifest:
    format: str
    name: str
    version: str
    description: str = ""
    author: str = ""
    license: str = "MIT"
    mcp_min_version: str = ""
    allow_outbound: list[str] = field(default_factory=list)
    skills: list[Artifact] = field(default_factory=list)
    servers: list[ServerDef] = field(default_factory=list)
    subagents: list[Artifact] = field(default_factory=list)
    files: list[Artifact] = field(default_factory=list)
    signatures: list[dict[str, Any]] = field(default_factory=list)

    @property
    def artifacts(self) -> list[Artifact]:
        return [*self.skills, *self.subagents, *self.files]

    def validate(self) -> list[str]:
        """Return human-readable structural errors (empty means valid)."""
        errors: list[str] = []
        if self.format != FORMAT:
            errors.append(f"format must be {FORMAT!r}, got {self.format!r}")
        if not NAME_RE.match(self.name):
            errors.append(f"name must be a lowercase scoped slug, got {self.name!r}")
        if not SEMVER_RE.match(self.version):
            errors.append(f"version must be semver, got {self.version!r}")
        errors.extend(self.transport_errors())
        ids = [a.id for a in self.artifacts] + [s.id for s in self.servers]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            errors.append(f"duplicate ids: {', '.join(duplicates)}")
        # With a repeated name, a check may read one tool while the client runs the other.
        tools = [f"{s.id}.{t.name}" for s in self.servers for t in s.tools]
        repeated = sorted({t for t in tools if tools.count(t) > 1})
        if repeated:
            errors.append(f"duplicate tools: {', '.join(repeated)}")
        return errors

    def transport_errors(self) -> list[str]:
        errors: list[str] = []
        for server in self.servers:
            if server.transport not in {"stdio", "http", "sse"}:
                errors.append(f"server {server.id!r}: unknown transport {server.transport!r}")
            if server.transport == "stdio" and not server.command:
                errors.append(f"server {server.id!r}: stdio requires a command")
            if server.transport in {"http", "sse"} and not server.url:
                errors.append(f"server {server.id!r}: {server.transport} requires a url")
        return errors

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "format": self.format,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "license": self.license,
        }
        if self.mcp_min_version:
            data["mcpMinVersion"] = self.mcp_min_version
        if self.allow_outbound:
            data["allowOutbound"] = self.allow_outbound
        for key, artifacts in (
            ("skills", self.skills),
            ("subagents", self.subagents),
            ("files", self.files),
        ):
            if artifacts:
                data[key] = [
                    {
                        "id": a.id,
                        "path": a.path,
                        "sha256": a.sha256,
                        "kind": a.kind,
                        **({"description": a.description} if a.description else {}),
                    }
                    for a in artifacts
                ]
        if self.servers:
            data["servers"] = [
                {
                    "id": s.id,
                    "transport": s.transport,
                    **({"command": s.command} if s.command else {}),
                    **({"args": s.args} if s.args else {}),
                    **({"url": s.url} if s.url else {}),
                    **({"env": s.env} if s.env else {}),
                    "tools": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            **({"readOnlyHint": t.read_only_hint} if t.read_only_hint else {}),
                        }
                        for t in s.tools
                    ],
                }
                for s in self.servers
            ]
        if self.signatures:
            data["signatures"] = self.signatures
        return data


def _as_artifact(item: dict[str, Any], kind: str) -> Artifact:
    try:
        return Artifact(
            id=str(item["id"]),
            path=str(item["path"]),
            sha256=str(item.get("sha256", "")),
            kind=str(item.get("kind", kind)),
            description=str(item.get("description", "")),
        )
    except KeyError as exc:
        raise ManifestError(f"artifact missing required field {exc}") from exc


def _as_tool(item: dict[str, Any]) -> ToolDef:
    try:
        return ToolDef(
            name=str(item["name"]),
            description=str(item.get("description", "")),
            input_schema=dict(item.get("inputSchema") or {}),
            read_only_hint=bool(item.get("readOnlyHint", False)),
        )
    except KeyError as exc:
        raise ManifestError(f"tool missing required field {exc}") from exc


def _as_server(item: dict[str, Any]) -> ServerDef:
    try:
        return ServerDef(
            id=str(item["id"]),
            transport=str(item.get("transport", "stdio")),
            command=str(item.get("command", "")),
            args=[str(a) for a in item.get("args", [])],
            url=str(item.get("url", "")),
            env=[str(e) for e in item.get("env", [])],
            tools=[_as_tool(t) for t in item.get("tools", [])],
        )
    except KeyError as exc:
        raise ManifestError(f"server missing required field {exc}") from exc


def parse_manifest(raw: dict[str, Any]) -> BundleManifest:
    """Parse a raw manifest dict, raising ManifestError on bad structure."""
    if not isinstance(raw, dict):
        raise ManifestError("manifest root must be an object")
    try:
        return BundleManifest(
            format=str(raw["format"]),
            name=str(raw["name"]),
            version=str(raw["version"]),
            description=str(raw.get("description", "")),
            author=str(raw.get("author", "")),
            license=str(raw.get("license", "MIT")),
            mcp_min_version=str(raw.get("mcpMinVersion", "")),
            allow_outbound=[str(x) for x in raw.get("allowOutbound", [])],
            skills=[_as_artifact(a, "skill") for a in raw.get("skills", [])],
            subagents=[_as_artifact(a, "subagent") for a in raw.get("subagents", [])],
            files=[_as_artifact(a, "file") for a in raw.get("files", [])],
            servers=[_as_server(s) for s in raw.get("servers", [])],
            signatures=[dict(s) for s in raw.get("signatures", [])],
        )
    except KeyError as exc:
        raise ManifestError(f"manifest missing required field {exc}") from exc


def load_raw(root: Path) -> dict[str, Any]:
    path = root / MANIFEST_FILE
    if not path.is_file():
        raise ManifestError(f"missing {MANIFEST_FILE} in {root}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"invalid JSON in {MANIFEST_FILE}: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"{MANIFEST_FILE} root must be an object")
    return data


def write_raw(root: Path, raw: dict[str, Any]) -> Path:
    path = root / MANIFEST_FILE
    path.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def canonical_bytes(raw: dict[str, Any]) -> bytes:
    """Deterministic bytes for hashing/signing; excludes the signatures array."""
    payload = {k: v for k, v in raw.items() if k != "signatures"}
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
