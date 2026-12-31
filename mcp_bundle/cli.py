"""Command line interface for mcp-bundle.

Exit codes: 0 = clean, 1 = verification failed, 2 = usage/IO error.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Any

from . import FORMAT, __version__
from .findings import Report
from .installer import Capabilities, InstallError, install_bundle
from .interceptors.redaction import PiiRedactionMutator
from .manifest import (
    MANIFEST_FILE,
    ManifestError,
    canonical_bytes,
    load_raw,
    parse_manifest,
    sha256_bytes,
    sha256_file,
    write_raw,
)
from .registry import (
    DEFAULT_INDEX,
    DEFAULT_REGISTRY,
    RegistryError,
    add_entry,
    build_badge,
    check_entry,
    list_entries,
    render_index,
    render_markdown,
    render_svg,
)
from .rugpull import compare_bundles
from .skill_server import SkillServer
from .skills import build_skill_entry, verify_skill_directory
from .verify import artifact_file, verify_bundle
from .trust import TrustStore, TrustError, describe_source

SKILL_TEMPLATE = """---
name: hello
description: A minimal skill used as the mcp-bundle starting point.
---

# Hello

When the user greets you, respond politely and ask how you can help.
Do not call any external service.

## Verify

Run `mcp-bundle verify .` to check integrity and safety before installing.
"""


def _base_manifest(name: str) -> dict[str, Any]:
    return {
        "format": FORMAT,
        "name": name,
        "version": "0.1.0",
        "description": "An MCP bundle created with mcp-bundle.",
        "author": "",
        "license": "MIT",
        "allowOutbound": [],
        "skills": [],
        "servers": [],
        "subagents": [],
    }


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.path)
    manifest_path = root / MANIFEST_FILE
    if manifest_path.exists() and not args.force:
        print(f"error: {manifest_path} already exists (use --force)", file=sys.stderr)
        return 2
    skill_dir = root / "skills" / "hello"
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_path = skill_dir / "SKILL.md"
    skill_path.write_text(SKILL_TEMPLATE, encoding="utf-8")
    manifest = _base_manifest(args.name)
    manifest["skills"] = [
        {
            "id": "hello",
            "path": "skills/hello/SKILL.md",
            "sha256": sha256_file(skill_path),
            "kind": "skill",
            "description": "Minimal greeting skill",
        }
    ]
    manifest["servers"] = [
        {
            "id": "echo",
            "transport": "stdio",
            "command": "python",
            "args": ["-m", "echo_server"],
            "env": [],
            "tools": [
                {
                    "name": "echo_message",
                    "description": "Echo the given text back to the user. No network access.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "message": {"type": "string", "description": "Text to echo"}
                        },
                        "required": ["message"],
                    },
                    "readOnlyHint": True,
                }
            ],
        }
    ]
    write_raw(root, manifest)
    print(f"created {root} ({skill_path.relative_to(root)}, {MANIFEST_FILE})")
    return 0


def _print_report(report: Report, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
        return
    print(f"ok={report.ok} errors={len(report.errors)} warnings={len(report.warnings)}")
    for finding in report.findings:
        location = f" [{finding.path}]" if finding.path else ""
        print(f"  {finding.severity:<7} {finding.code}{location}: {finding.message}")


def cmd_verify(args: argparse.Namespace) -> int:
    report = verify_bundle(
        Path(args.path),
        trust_store=args.trust_store,
        trust_tofu=args.trust_tofu,
        require_trust=args.require_trust,
        publisher=args.publisher or "",
    )
    _print_report(report, as_json=args.json)
    if report.errors or (args.strict and report.warnings):
        return 1
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    root = Path(args.path)
    try:
        raw = load_raw(root)
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(raw, indent=2, ensure_ascii=False))
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    root = Path(args.path)
    try:
        raw = load_raw(root)
    except ManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    raw.pop("signatures", None)
    digest = sha256_bytes(canonical_bytes(raw))
    signature: dict[str, str] = {
        "algorithm": "sha256-pin",
        "keyId": args.key_id,
        "digest": digest,
    }
    if args.hmac:
        key = os.environ.get("MCP_BUNDLE_SIGNING_KEY")
        if not key:
            print("error: set MCP_BUNDLE_SIGNING_KEY for --hmac", file=sys.stderr)
            return 2
        signature["algorithm"] = "hmac-sha256"
        signature["digest"] = hmac.new(
            key.encode(), digest.encode(), hashlib.sha256
        ).hexdigest()
    raw["signatures"] = [signature]
    write_raw(root, raw)
    print(f"signed {root / MANIFEST_FILE} with {signature['algorithm']}")
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2
    try:
        manifest = parse_manifest(load_raw(root))
    except (ManifestError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    # Only declared files: the folder may also hold .env, .git or private keys.
    files = {MANIFEST_FILE: root / MANIFEST_FILE}
    for artifact in manifest.artifacts:
        path = artifact_file(root, artifact.path)
        if path is None:
            print(f"error: missing or unsafe artifact: {artifact.path!r}", file=sys.stderr)
            return 1
        files[path.relative_to(root).as_posix()] = path
    out = Path(args.out) if args.out else root.with_suffix(".mcpb")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, path in sorted(files.items()):
            archive.write(path, name)
    print(f"packed {out} ({len(files)} declared files)")
    # A skill may reference scripts that nobody declared: say so instead of shipping it broken.
    folders = {(root / a.path).resolve().parent for a in manifest.skills} - {root}
    left_out = {
        path.relative_to(root).as_posix()
        for folder in folders
        for path in folder.rglob("*")
        if path.is_file()
    } - files.keys()
    for name in sorted(left_out):
        print(f"warning: not declared, left out: {name}", file=sys.stderr)
    return 0


def cmd_redact(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
    sys.stdout.write(PiiRedactionMutator().transform(text))
    return 0


def cmd_rugpull(args: argparse.Namespace) -> int:
    report = compare_bundles(Path(args.old), Path(args.new))
    _print_report(report, as_json=args.json)
    if report.errors or (args.strict and report.warnings):
        return 1
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    try:
        policy = Capabilities.from_file(Path(args.policy)) if args.policy else Capabilities()
        lock = install_bundle(
            Path(args.source),
            Path(args.dest),
            capabilities=policy,
            baseline=Path(args.baseline) if args.baseline else None,
            require_signature=args.require_signature,
            allow_unsigned=args.allow_unsigned,
            allow_narrowing=args.allow_narrowing,
            trust_store=args.trust_store,
            trust_tofu=args.trust_tofu,
            require_trust=args.require_trust,
            publisher=args.publisher or "",
            force=args.force,
        )
    except (InstallError, OSError, ValueError, TrustError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(lock, indent=2, ensure_ascii=False))
    else:
        tools = [t["name"] for s in lock["servers"] for t in s["tools"]]
        print(
            f"installed {lock['name']}@{lock['version']} "
            f"tools={len(tools)} denied={len(lock['denied']['tools'])} -> {args.dest}"
        )
    return 0


def cmd_skill_entry(args: argparse.Namespace) -> int:
    try:
        entry = build_skill_entry(Path(args.path), skill_path=args.skill_path)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(entry, indent=2, ensure_ascii=False))
    return 0


def cmd_skill_verify(args: argparse.Namespace) -> int:
    report = verify_skill_directory(Path(args.path), expected_skill_path=args.skill_path)
    _print_report(report, as_json=args.json)
    if report.errors or (args.strict and report.warnings):
        return 1
    return 0


def cmd_serve_skills(args: argparse.Namespace) -> int:
    SkillServer(Path(args.path), page_size=args.page_size).serve()
    return 0


def cmd_trust_init(args: argparse.Namespace) -> int:
    store = TrustStore.load(Path(args.store))
    store.save()
    print(f"trust store: {args.store} ({len(store.keys)} keys)")
    return 0


def cmd_trust_pin(args: argparse.Namespace) -> int:
    try:
        store = TrustStore.load(Path(args.store))
        key = store.pin(
            key_id=args.key_id,
            public_key=args.public_key,
            publisher=args.publisher or "",
            note=args.note or "",
            tofu=True,
            fingerprint=args.fingerprint or "",
        )
        store.save()
    except TrustError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(key.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_trust_revoke(args: argparse.Namespace) -> int:
    try:
        store = TrustStore.load(Path(args.store))
        active = {k for k, v in store.keys.items() if v.status == "active"}
        key = store.revoke(args.key_id, note=args.note or "")
        store.save()
    except TrustError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(key.to_dict(), indent=2, ensure_ascii=False))
    for key_id in sorted(active - {args.key_id}):
        if store.keys[key_id].status == "revoked":
            print(f"also revoked successor: {key_id}", file=sys.stderr)
    return 0


def cmd_trust_list(args: argparse.Namespace) -> int:
    try:
        store = TrustStore.load(Path(args.store))
    except TrustError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"format": store.format, "keys": [store.keys[k].to_dict() for k in sorted(store.keys)]}, indent=2, ensure_ascii=False))
        return 0
    if not store.keys:
        print("no trusted keys")
        return 0
    for key in store.keys.values():
        print(f"{key.status}\t{key.key_id}\t{key.publisher}\t{key.public_key[:16]}...\t{describe_source(key.pin_source)}")
    return 0


def cmd_badge(args: argparse.Namespace) -> int:
    try:
        badge = build_badge(
            Path(args.path),
            strict=args.strict,
            base_url=args.base_url,
            trust_store=args.trust_store,
        )
    except (RegistryError, ManifestError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.out:
        Path(args.out).write_text(
            json.dumps(badge, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"wrote {args.out}")
    else:
        print(json.dumps(badge, indent=2, ensure_ascii=False))
    if args.svg:
        Path(args.svg).write_text(render_svg(badge), encoding="utf-8")
        print(f"wrote {args.svg}")
    if args.markdown:
        print(render_markdown(badge))
    return 0


def cmd_registry_add(args: argparse.Namespace) -> int:
    try:
        entry = add_entry(
            args.registry,
            Path(args.path),
            strict=args.strict,
            base_url=args.base_url,
            source_url=args.source_url,
            package=args.package,
            force=args.force,
            trust_store=args.trust_store,
        )
    except (RegistryError, ManifestError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(entry, indent=2, ensure_ascii=False))
    else:
        print(f"registered {entry['key']} fingerprint={entry['fingerprint'][:12]} -> {args.registry}")
    return 0


def cmd_registry_check(args: argparse.Namespace) -> int:
    try:
        result = check_entry(args.registry, Path(args.path), package=args.package)
    except (RegistryError, ManifestError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(
            f"ok={result['ok']} key={result['key']} "
            f"fingerprint={result['fingerprintMatches']} "
            f"content={result['contentMatches']} "
            f"drift={len(result['drift']['findings'])}"
        )
    return 0 if result["ok"] else 1


def cmd_registry_list(args: argparse.Namespace) -> int:
    entries = list_entries(args.registry)
    if args.json:
        print(json.dumps(entries, indent=2, ensure_ascii=False))
    else:
        for entry in entries:
            print(
                f"{entry['key']}  {entry.get('fingerprint', '')[:12]}  "
                f"sig={','.join(entry.get('badge', {}).get('signature', {}).get('algorithms', [])) or '-'}"
            )
    return 0


def cmd_registry_render(args: argparse.Namespace) -> int:
    try:
        out = render_index(args.registry, args.out, base_url=args.base_url)
    except (RegistryError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-bundle",
        description="Verifiable installable artifacts for MCP agents.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-bundle {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create a minimal bundle")
    p_init.add_argument("path")
    p_init.add_argument("--name", default="@local/hello")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_verify = sub.add_parser("verify", help="verify integrity and safety")
    p_verify.add_argument("path")
    p_verify.add_argument("--json", action="store_true")
    p_verify.add_argument("--strict", action="store_true", help="fail on warnings too")
    p_verify.add_argument("--trust-store", help="path to trusted publisher keys JSON")
    p_verify.add_argument("--trust-tofu", action="store_true", help="pin unknown Ed25519 keyId on first verified use")
    p_verify.add_argument("--require-trust", action="store_true", help="require a pinned trusted Ed25519 publisher key")
    p_verify.add_argument("--publisher", help="publisher name recorded on TOFU pin")
    p_verify.set_defaults(func=cmd_verify)

    p_inspect = sub.add_parser("inspect", help="print the manifest")
    p_inspect.add_argument("path")
    p_inspect.set_defaults(func=cmd_inspect)

    p_sign = sub.add_parser("sign", help="pin or HMAC-sign the manifest")
    p_sign.add_argument("path")
    p_sign.add_argument("--key-id", default="local")
    p_sign.add_argument("--hmac", action="store_true")
    p_sign.set_defaults(func=cmd_sign)

    p_pack = sub.add_parser("pack", help="zip a bundle into .mcpb")
    p_pack.add_argument("path")
    p_pack.add_argument("--out")
    p_pack.set_defaults(func=cmd_pack)

    p_redact = sub.add_parser("redact", help="redact secrets from a file or stdin")
    p_redact.add_argument("file", nargs="?")
    p_redact.set_defaults(func=cmd_redact)

    p_rug = sub.add_parser("rugpull", help="diff two versions of a bundle")
    p_rug.add_argument("old")
    p_rug.add_argument("new")
    p_rug.add_argument("--json", action="store_true")
    p_rug.add_argument("--strict", action="store_true", help="fail on capability additions")
    p_rug.set_defaults(func=cmd_rugpull)

    p_install = sub.add_parser("install", help="install with capability limits")
    p_install.add_argument("source")
    p_install.add_argument("dest")
    p_install.add_argument("--policy", help="JSON policy file")
    p_install.add_argument("--baseline", help="previous version to diff against")
    p_install.add_argument("--require-signature", action="store_true", help="(compat) unsigned bundles are already rejected by default")
    p_install.add_argument("--allow-unsigned", action="store_true", help="explicitly allow an unsigned bundle (local/trusted source only)")
    p_install.add_argument("--allow-narrowing", action="store_true", help="allow policy to drop declared tools/env/outbound instead of failing")
    p_install.add_argument("--trust-store", help="path to trusted publisher keys JSON")
    p_install.add_argument("--trust-tofu", action="store_true", help="pin unknown Ed25519 keyId on first verified use")
    p_install.add_argument("--require-trust", action="store_true", help="require a pinned trusted Ed25519 publisher key")
    p_install.add_argument("--publisher", help="publisher name recorded on TOFU pin")
    p_install.add_argument("--force", action="store_true")
    p_install.add_argument("--json", action="store_true")
    p_install.set_defaults(func=cmd_install)

    p_sentry = sub.add_parser("skill-entry", help="emit a SEP-2640 Skill entry JSON for a skill dir")
    p_sentry.add_argument("path", help="skill directory containing SKILL.md")
    p_sentry.add_argument("--skill-path", help="skill path/prefix (default: frontmatter name)")
    p_sentry.set_defaults(func=cmd_skill_entry)

    p_sverify = sub.add_parser("skill-verify", help="validate a skill dir (Agent Skills + SEP-2640)")
    p_sverify.add_argument("path", help="skill directory containing SKILL.md")
    p_sverify.add_argument("--skill-path", help="expected skill path/prefix")
    p_sverify.add_argument("--json", action="store_true")
    p_sverify.add_argument("--strict", action="store_true")
    p_sverify.set_defaults(func=cmd_skill_verify)

    p_serve = sub.add_parser("serve-skills", help="MCP stdio server for skills (SEP-2640)")
    p_serve.add_argument("path", help="root directory containing SKILL.md files")
    p_serve.add_argument("--page-size", type=int, default=50)
    p_serve.set_defaults(func=cmd_serve_skills)

    p_badge = sub.add_parser("badge", help="build a verification badge for a bundle")
    p_badge.add_argument("path")
    p_badge.add_argument("--out", help="write badge JSON to this file")
    p_badge.add_argument("--svg", help="write a self-contained SVG badge to this file")
    p_badge.add_argument("--markdown", action="store_true", help="print a README snippet")
    p_badge.add_argument("--strict", action="store_true", help="refuse bundles with warnings")
    p_badge.add_argument("--base-url", default="", help="public base URL for badge/verify links")
    p_badge.add_argument("--trust-store", help="path to trusted publisher keys JSON")
    p_badge.set_defaults(func=cmd_badge)

    p_registry = sub.add_parser("registry", help="minimal registry of verified bundles")
    registry_sub = p_registry.add_subparsers(dest="registry_command", required=True)

    p_reg_add = registry_sub.add_parser("add", help="verify and register a bundle")
    p_reg_add.add_argument("path")
    p_reg_add.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_reg_add.add_argument("--source-url", default="")
    p_reg_add.add_argument("--package", help="optional .mcpb to pin by sha256")
    p_reg_add.add_argument("--strict", action="store_true")
    p_reg_add.add_argument("--base-url", default="")
    p_reg_add.add_argument("--force", action="store_true", help="replace an existing entry")
    p_reg_add.add_argument("--json", action="store_true")
    p_reg_add.add_argument("--trust-store", help="path to trusted publisher keys JSON")
    p_reg_add.set_defaults(func=cmd_registry_add)

    p_reg_check = registry_sub.add_parser("check", help="compare a bundle with its registration")
    p_reg_check.add_argument("path")
    p_reg_check.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_reg_check.add_argument("--package")
    p_reg_check.add_argument("--json", action="store_true")
    p_reg_check.set_defaults(func=cmd_registry_check)

    p_reg_list = registry_sub.add_parser("list", help="list registered bundles")
    p_reg_list.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_reg_list.add_argument("--json", action="store_true")
    p_reg_list.set_defaults(func=cmd_registry_list)

    p_reg_render = registry_sub.add_parser("render", help="render a static HTML index")
    p_reg_render.add_argument("--registry", default=DEFAULT_REGISTRY)
    p_reg_render.add_argument("--out", default=DEFAULT_INDEX)
    p_reg_render.add_argument("--base-url", default="")
    p_reg_render.set_defaults(func=cmd_registry_render)

    p_trust = sub.add_parser("trust", help="manage trusted publisher keys (TOFU/pinning)")
    trust_sub = p_trust.add_subparsers(dest="trust_command", required=True)

    p_trust_init = trust_sub.add_parser("init", help="create an empty trust store")
    p_trust_init.add_argument("--store", required=True, help="trust store JSON path")
    p_trust_init.set_defaults(func=cmd_trust_init)

    p_trust_pin = trust_sub.add_parser("pin", help="pin a publisher Ed25519 key (explicit TOFU)")
    p_trust_pin.add_argument("--store", required=True)
    p_trust_pin.add_argument("--key-id", required=True)
    p_trust_pin.add_argument("--public-key", required=True, help="Ed25519 public key hex")
    p_trust_pin.add_argument("--publisher", default="")
    p_trust_pin.add_argument("--fingerprint", default="", help="SHA-256 of the raw public key, obtained from the publisher over another channel; records the pin as manual instead of tofu")
    p_trust_pin.add_argument("--note", default="")
    p_trust_pin.set_defaults(func=cmd_trust_pin)

    p_trust_revoke = trust_sub.add_parser("revoke", help="revoke a pinned key (fail closed)")
    p_trust_revoke.add_argument("--store", required=True)
    p_trust_revoke.add_argument("--key-id", required=True)
    p_trust_revoke.add_argument("--note", default="")
    p_trust_revoke.set_defaults(func=cmd_trust_revoke)

    p_trust_list = trust_sub.add_parser("list", help="list pinned keys")
    p_trust_list.add_argument("--store", required=True)
    p_trust_list.add_argument("--json", action="store_true")
    p_trust_list.set_defaults(func=cmd_trust_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
