"""Capability-limited installation of a verified bundle.

The installer never executes a server. It copies only the declared files,
filters tools/outbound/env through an explicit policy, and writes a lock file
describing exactly what the caller allowed.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .manifest import (
    MANIFEST_FILE,
    BundleManifest,
    ManifestError,
    canonical_bytes,
    load_raw,
    parse_manifest,
    sha256_bytes,
)
from .rugpull import compare_raw
from .trust import TrustStore, key_fingerprint
from .verify import _safe_path as safe_path
from .verify import verify_bundle

LOCK_FILE = "install.lock.json"


class InstallError(Exception):
    """Installation refused for a safety or policy reason."""


@dataclass(slots=True)
class Capabilities:
    """Allowlists. Empty means 'allow everything declared'."""

    allow_tools: tuple[str, ...] = ()
    allow_outbound: tuple[str, ...] = ()
    allow_env: tuple[str, ...] = ()
    max_tools: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Capabilities":
        return cls(
            allow_tools=tuple(str(p) for p in data.get("allowTools", ())),
            allow_outbound=tuple(str(p) for p in data.get("allowOutbound", ())),
            allow_env=tuple(str(p) for p in data.get("allowEnv", ())),
            max_tools=data.get("maxTools"),
        )

    @classmethod
    def from_file(cls, path: Path) -> "Capabilities":
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise InstallError(f"policy root must be an object: {path}")
        return cls.from_dict(data)

    def allows_tool(self, qualified: str, bare: str) -> bool:
        if not self.allow_tools:
            return True
        return any(
            fnmatch.fnmatchcase(name, pattern)
            for name in (qualified, bare)
            for pattern in self.allow_tools
        )

    def as_dict(self) -> dict[str, Any]:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()}


def install_bundle(
    source: Path,
    destination: Path,
    *,
    capabilities: Capabilities | None = None,
    baseline: Path | None = None,
    require_signature: bool = False,
    allow_unsigned: bool = False,
    allow_narrowing: bool = False,
    trust_store: Path | str | None = None,
    trust_tofu: bool = False,
    require_trust: bool = False,
    publisher: str = "",
    force: bool = False,
) -> dict[str, Any]:
    """Verify, diff, filter and copy a bundle. Returns the install lock."""
    source, destination = Path(source), Path(destination)
    if destination.exists() and not force:
        raise InstallError(f"destination already exists: {destination} (use --force)")

    report = verify_bundle(
        source,
        trust_store=trust_store,
        trust_tofu=trust_tofu,
        require_trust=require_trust,
        publisher=publisher,
    )
    if not report.ok:
        codes = ", ".join(sorted({f.code for f in report.errors}))
        raise InstallError(f"verification failed: {codes}")
    unpinned = sorted(f.path for f in report.findings if f.code == "INTEGRITY_UNPINNED")
    if unpinned:
        raise InstallError(f"artifacts without sha256: {', '.join(unpinned)}")

    raw = load_raw(source)
    try:
        manifest = parse_manifest(raw)
    except ManifestError as exc:
        raise InstallError(f"invalid manifest: {exc}") from exc

    # A sha256-pin is not a signature: anyone who edits the bundle can recompute it.
    signed = any(f.code in {"ED25519_OK", "HMAC_OK"} for f in report.findings)
    if not signed and not allow_unsigned:
        raise InstallError(
            "bundle is unsigned (a sha256-pin is not a signature); refuse to install "
            "(pass --allow-unsigned for an explicit local trust decision)"
        )
    if require_signature and not signed:
        raise InstallError("bundle is unsigned (a sha256-pin is not a signature) and --require-signature was set")

    if baseline is not None:
        try:
            delta = compare_raw(load_raw(baseline), raw)
        except ManifestError as exc:
            raise InstallError(f"invalid baseline: {exc}") from exc
        blocking = [f for f in delta.findings if f.severity in {"error", "warning"}]
        if blocking:
            codes = ", ".join(sorted({f.code for f in blocking}))
            raise InstallError(f"capability change since baseline: {codes}")

    policy = capabilities or Capabilities()
    effective_servers: list[dict[str, Any]] = []
    denied_tools: list[str] = []
    denied_env: list[str] = []
    allowed_count = 0

    for server in manifest.servers:
        kept_tools: list[dict[str, Any]] = []
        for tool in server.tools:
            qualified = f"{server.id}.{tool.name}"
            if policy.allows_tool(qualified, tool.name):
                kept_tools.append(
                    {
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": tool.input_schema,
                        "readOnlyHint": tool.read_only_hint,
                    }
                )
                allowed_count += 1
            else:
                denied_tools.append(qualified)
        if policy.max_tools is not None and allowed_count > policy.max_tools:
            raise InstallError(f"too many allowed tools (max {policy.max_tools})")

        kept_env: list[str] = []
        for name in server.env:
            if not policy.allow_env or name in policy.allow_env:
                kept_env.append(name)
            else:
                denied_env.append(f"{server.id}.{name}")

        target = server.url or server.command
        effective_servers.append(
            {
                "id": server.id,
                "transport": server.transport,
                "command": server.command,
                "args": server.args,
                "url": server.url,
                "env": kept_env,
                "tools": kept_tools,
                "target": target,
            }
        )

    outbound = [
        host
        for host in manifest.allow_outbound
        if not policy.allow_outbound or host in policy.allow_outbound
    ]
    denied_outbound = [host for host in manifest.allow_outbound if host not in outbound]

    denied = {
        "tools": denied_tools,
        "env": denied_env,
        "outbound": denied_outbound,
    }
    narrowed = [k for k, v in denied.items() if v]
    if narrowed and not allow_narrowing:
        details = ", ".join(f"{k}={denied[k]}" for k in narrowed)
        raise InstallError(
            "bundle declares capabilities outside the install policy "
            f"({details}); pass --allow-narrowing to install a reduced bundle"
        )

    # Copy only declared files. Undeclared files in the source are not installed.
    destination.mkdir(parents=True, exist_ok=True)
    for relative in [MANIFEST_FILE, *(a.path for a in manifest.artifacts)]:
        resolved = safe_path(source, relative)
        if resolved is None or not resolved.is_file() or resolved.is_symlink():
            raise InstallError(f"unsafe or missing file: {relative}")
        target = destination / relative
        if not target.resolve().is_relative_to(destination.resolve()):
            raise InstallError(f"file would be written outside the destination: {relative}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(resolved.read_bytes())

    pins: list[dict[str, Any]] = []
    if trust_store:
        store = TrustStore.load(Path(trust_store))
        for signature in raw.get("signatures") or []:
            key = store.get(str(signature.get("keyId", "")))
            if key and signature.get("algorithm") == "ed25519":
                pins.append(
                    {
                        "keyId": key.key_id,
                        "source": key.pin_source,
                        "fingerprint": key_fingerprint(key.public_key),
                        "pinnedAt": key.pinned_at,
                    }
                )

    lock: dict[str, Any] = {
        "format": "io.modelcontextprotocol.bundle/install/0.1",
        "name": manifest.name,
        "version": manifest.version,
        "manifestSha256": sha256_bytes(canonical_bytes(raw)),
        "installedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy": policy.as_dict(),
        "outbound": outbound,
        "servers": effective_servers,
        "denied": denied,
        "trust": {
            "store": str(trust_store) if trust_store else None,
            "tofu": trust_tofu,
            "required": require_trust,
            "publisher": publisher or None,
            "pins": pins,
        },
    }
    (destination / LOCK_FILE).write_text(
        json.dumps(lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return lock
