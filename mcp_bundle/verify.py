"""Bundle verification: integrity, path safety, secrets, poison and signatures.

Run this at install time (registry) and at runtime (gateway). It is meant to be
boring, fast and dependency-free so it can run anywhere.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .findings import Finding, Report
from .interceptors.poisoning import URL_RE, ToolPoisoningValidator
from .manifest import (
    MANIFEST_FILE,
    BundleManifest,
    ManifestError,
    canonical_bytes,
    load_raw,
    parse_manifest,
    sha256_bytes,
    sha256_file,
)
from .skills import verify_declared_skills
from .trust import TrustStore, TrustError

MAX_SCAN_BYTES = 2 * 1024 * 1024

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    (
        "ASSIGNED_SECRET",
        re.compile(
            r"\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
            re.IGNORECASE,
        ),
    ),
)

SHELL_METACHARACTER = re.compile(r"[|;&`$()]")
DANGEROUS_COMMAND = re.compile(r"\b(rm\s+-rf\s+[/~]|sudo\b|\beval\b|curl[^\n]*\|\s*(?:sh|bash)\b)", re.IGNORECASE)
SECRET_ENV_NAME = re.compile(r"\b(API_KEY|TOKEN|PASSWORD|SECRET|CREDENTIAL)\b", re.IGNORECASE)
WRITE_VERB = re.compile(r"^(delete|remove|write|send|execute|upload|update|push)_", re.IGNORECASE)


def _safe_path(root: Path, relative: str) -> Path | None:
    """Resolve an artifact path, refusing traversal and symlink escapes."""
    candidate = Path(relative)
    # ".." can leave the source and come back, but then land outside the install folder.
    if candidate.is_absolute() or candidate.drive or ".." in candidate.parts:
        return None
    resolved_root = root.resolve()
    resolved = (root / candidate).resolve()
    if not resolved.is_relative_to(resolved_root):
        return None
    for parent in (root / candidate).parents:
        if parent == root:
            break
        if parent.is_symlink():
            return None
    return resolved


def artifact_file(root: Path, relative: str) -> Path | None:
    """The artifact's real file, or None if it is missing, unsafe or a symlink."""
    resolved = _safe_path(root, relative)
    if resolved is None or not resolved.is_file() or (root / relative).is_symlink():
        return None
    return resolved


def _check_manifest(raw: dict[str, Any], report: Report) -> BundleManifest | None:
    try:
        manifest = parse_manifest(raw)
    except ManifestError as exc:
        report.add(Finding("error", "MANIFEST_INVALID", str(exc), MANIFEST_FILE))
        return None
    for error in manifest.validate():
        report.add(Finding("error", "MANIFEST_INVALID", error, MANIFEST_FILE))
    return manifest


def _check_artifacts(root: Path, manifest: BundleManifest, report: Report, *, signed: bool) -> None:
    validator = ToolPoisoningValidator(manifest.allow_outbound)
    # The list decides, not the declared kind: a skill marked "file" is still a skill.
    instructions = {a.path for a in [*manifest.skills, *manifest.subagents]}
    for artifact in manifest.artifacts:
        resolved = _safe_path(root, artifact.path)
        if resolved is None:
            report.add(
                Finding("error", "PATH_UNSAFE", f"unsafe path {artifact.path!r}", artifact.path)
            )
            continue
        if not resolved.is_file():
            report.add(
                Finding("error", "ARTIFACT_MISSING", "artifact not found", artifact.path)
            )
            continue
        if (root / artifact.path).is_symlink():
            report.add(
                Finding("error", "ARTIFACT_SYMLINK", "artifact is a symlink", artifact.path)
            )
            continue
        digest = sha256_file(resolved)
        if artifact.sha256:
            expected = artifact.sha256.lower().strip()
            if not hmac.compare_digest(digest, expected):
                report.add(
                    Finding(
                        "error",
                        "INTEGRITY_MISMATCH",
                        f"sha256 {digest} != pinned {expected}",
                        artifact.path,
                    )
                )
        else:
            # A signature covers the manifest only: without a pin the file can change under it.
            report.add(
                Finding(
                    "error" if signed else "warning",
                    "INTEGRITY_UNPINNED",
                    "artifact has no sha256 pin",
                    artifact.path,
                )
            )
        is_instructions = artifact.path in instructions or artifact.kind in {"skill", "subagent"}
        if resolved.stat().st_size > MAX_SCAN_BYTES:
            report.add(
                Finding(
                    "error" if is_instructions else "warning",
                    "TOO_LARGE_TO_SCAN",
                    f"over {MAX_SCAN_BYTES} bytes: not scanned for secrets or poisoning",
                    artifact.path,
                )
            )
            continue
        # Every file, whatever its name: secrets live in .env, .pem or .sh too.
        text = resolved.read_text(encoding="utf-8", errors="replace")
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                report.add(
                    Finding(
                        "error",
                        f"SECRET_{label}",
                        "possible embedded credential",
                        artifact.path,
                    )
                )
        if is_instructions:
            for finding in validator.scan(text, artifact.path, "content"):
                if finding.code in {
                    "POISON_EXFIL_ENDPOINT",
                    "POISON_EXFIL_DATA",
                    "POISON_CREDENTIAL_PATH",
                    "POISON_INSTRUCTION_OVERRIDE",
                }:
                    report.add(finding)


def _check_skills(root: Path, manifest: BundleManifest, report: Report) -> None:
    report.findings.extend(verify_declared_skills(root, manifest).findings)


def _check_servers(manifest: BundleManifest, report: Report) -> None:
    validator = ToolPoisoningValidator(manifest.allow_outbound)
    for server in manifest.servers:
        if server.command:
            if DANGEROUS_COMMAND.search(server.command):
                report.add(
                    Finding(
                        "error",
                        "COMMAND_DANGEROUS",
                        "server command contains a destructive pattern",
                        server.id,
                    )
                )
            for arg in server.args:
                if SHELL_METACHARACTER.search(arg):
                    report.add(
                        Finding(
                            "error",
                            "COMMAND_SHELL_METACHARACTER",
                            f"argument {arg!r} contains shell metacharacters",
                            server.id,
                        )
                    )
        for env_name in server.env:
            if SECRET_ENV_NAME.search(env_name):
                report.add(
                    Finding(
                        "warning",
                        "ENV_SECRET_PASSTHROUGH",
                        f"server inherits credential-like variable {env_name!r}",
                        server.id,
                    )
                )
        for tool in server.tools:
            decision = validator.validate(
                _tool_context(server.id, tool.name, tool.description, tool.input_schema)
            )
            for finding in decision.findings:
                report.add(finding)
            if tool.read_only_hint and WRITE_VERB.match(tool.name):
                report.add(
                    Finding(
                        "warning",
                        "MISLEADING_READ_ONLY",
                        f"tool {tool.name!r} has readOnlyHint but a write verb",
                        server.id,
                    )
                )
            for url in URL_RE.findall(tool.description):
                host = (urlparse(url).hostname or "").lower()
                if host and host not in {h.lower() for h in manifest.allow_outbound}:
                    report.add(
                        Finding(
                            "warning",
                            "UNDECLARED_OUTBOUND",
                            f"tool description references undeclared host {host!r}",
                            server.id,
                        )
                    )


def _tool_context(origin: str, name: str, description: str, schema: dict[str, Any]) -> Any:
    from .interceptors.base import ToolCallContext

    return ToolCallContext(
        tool_name=name, description=description, arguments=schema, origin=origin
    )


def _check_signatures(
    raw: dict[str, Any],
    report: Report,
    *,
    trust_store: "TrustStore | None" = None,
    trust_tofu: bool = False,
    require_trust: bool = False,
    publisher: str = "",
) -> None:
    signatures = raw.get("signatures") or []
    if not signatures:
        report.add(
            Finding(
                "info",
                "UNSIGNED",
                "bundle is unsigned; install only from a source you trust",
                MANIFEST_FILE,
            )
        )
        return
    digest = sha256_bytes(canonical_bytes(raw))
    for index, signature in enumerate(signatures):
        algorithm = str(signature.get("algorithm", ""))
        label = f"signatures[{index}]"
        if algorithm == "sha256-pin":
            if not hmac.compare_digest(str(signature.get("digest", "")), digest):
                report.add(
                    Finding("error", "PIN_MISMATCH", "manifest digest changed", label)
                )
            else:
                report.add(
                    Finding(
                        "info",
                        "PIN_OK",
                        "integrity pin matches (this is not authenticity)",
                        label,
                    )
                )
        elif algorithm == "hmac-sha256":
            key = os.environ.get("MCP_BUNDLE_SIGNING_KEY")
            if not key:
                report.add(
                    Finding(
                        "error",
                        "SIGNING_KEY_MISSING",
                        "set MCP_BUNDLE_SIGNING_KEY to verify HMAC signatures",
                        label,
                    )
                )
                continue
            expected = hmac.new(key.encode(), digest.encode(), hashlib.sha256).hexdigest()
            if hmac.compare_digest(str(signature.get("digest", "")), expected):
                report.add(Finding("info", "HMAC_OK", "HMAC signature valid", label))
            else:
                report.add(Finding("error", "HMAC_INVALID", "HMAC signature invalid", label))
        elif algorithm == "ed25519":
            try:
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            except ImportError:
                report.add(
                    Finding(
                        "error",
                        "ED25519_UNAVAILABLE",
                        "install mcp-bundle[crypto] to verify Ed25519 signatures",
                        label,
                    )
                )
                continue
            key_id = str(signature.get("keyId", ""))
            public_key_hex = str(signature.get("publicKey", "")).lower().strip()
            try:
                public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
                public_key.verify(bytes.fromhex(str(signature.get("signature", ""))), digest.encode())
            except (ValueError, InvalidSignature):
                report.add(Finding("error", "ED25519_INVALID", "Ed25519 signature invalid", label))
                continue

            if require_trust and trust_store is None:
                report.add(
                    Finding(
                        "error",
                        "TRUST_STORE_MISSING",
                        "a trust store is required to verify publisher identity",
                        label,
                    )
                )
                continue
            if trust_store is not None:
                if not key_id:
                    report.add(Finding("error", "TRUST_KEY_ID_MISSING", "ed25519 signature missing keyId", label))
                    continue
                try:
                    ok, message = trust_store.check_ed25519(
                        key_id=key_id,
                        public_key=public_key_hex,
                        tofu=trust_tofu,
                        publisher=publisher,
                    )
                except TrustError as exc:
                    report.add(Finding("error", "TRUST_KEY_NOT_TRUSTED", str(exc), label))
                    continue
                if not ok:
                    report.add(Finding("error", "TRUST_KEY_NOT_TRUSTED", message, label))
                    continue
                report.add(Finding("info", "TRUST_KEY_PINNED", message, label))
            elif require_trust:
                # unreachable due to earlier check, kept for clarity
                report.add(Finding("error", "TRUST_STORE_MISSING", "a trust store is required", label))
                continue

            report.add(Finding("info", "ED25519_OK", "Ed25519 signature valid", label))
        else:
            report.add(
                Finding("error", "SIGNATURE_UNKNOWN", f"unknown algorithm {algorithm!r}", label)
            )


def verify_bundle(
    root: Path,
    *,
    trust_store: TrustStore | Path | str | None = None,
    trust_tofu: bool = False,
    require_trust: bool = False,
    publisher: str = "",
) -> Report:
    """Verify a bundle directory. Never raises for bundle content problems."""
    report: list[Finding] = []
    result = Report(report)
    root = Path(root)
    if not root.is_dir():
        result.add(Finding("error", "ROOT_MISSING", f"not a directory: {root}"))
        return result
    try:
        raw = load_raw(root)
    except ManifestError as exc:
        result.add(Finding("error", "MANIFEST_INVALID", str(exc), MANIFEST_FILE))
        return result
    store: TrustStore | None = None
    if trust_store is not None:
        try:
            store = trust_store if isinstance(trust_store, TrustStore) else TrustStore.load(Path(trust_store))
        except TrustError as exc:
            result.add(Finding("error", "TRUST_STORE_INVALID", str(exc), str(trust_store)))
            return result
    manifest = _check_manifest(raw, result)
    if manifest is None:
        return result
    _check_artifacts(root, manifest, result, signed=bool(raw.get("signatures")))
    _check_skills(root, manifest, result)
    _check_servers(manifest, result)
    _check_signatures(raw, result, trust_store=store, trust_tofu=trust_tofu, require_trust=require_trust, publisher=publisher)
    # With a trust store, swapping the publisher signature for a plain pin must not pass.
    needs_trust = require_trust or (store is not None and bool(raw.get("signatures")))
    if needs_trust and not any(f.code == "TRUST_KEY_PINNED" for f in result.findings):
        result.add(
            Finding(
                "error",
                "TRUST_REQUIRED",
                "no trusted Ed25519 publisher key was verified for this bundle",
                MANIFEST_FILE,
            )
        )
    if store is not None and trust_tofu:
        try:
            store.save()
        except TrustError as exc:
            result.add(Finding("error", "TRUST_STORE_SAVE_FAILED", str(exc), str(store.path)))
    return result
