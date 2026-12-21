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
    sha256_bytes,
    sha256_file,
    write_raw,
)
from .rugpull import compare_bundles
from .skill_server import SkillServer
from .skills import build_skill_entry, verify_skill_directory
from .verify import verify_bundle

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
    report = verify_bundle(Path(args.path))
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
    out = Path(args.out) if args.out else root.with_suffix(".mcpb")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(root).as_posix())
    print(f"packed {out}")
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
            force=args.force,
        )
    except (InstallError, OSError, ValueError) as exc:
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
    p_install.add_argument("--require-signature", action="store_true")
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
