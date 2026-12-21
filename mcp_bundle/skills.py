"""Reference helpers for the Agent Skills format and MCP SEP-2640 mapping.

This module validates skill directories (Agent Skills spec) and can emit a
SEP-2640 `Skill` entry (io.modelcontextprotocol/skills) with resource digests.
It is stdlib-only on purpose so the reference stays portable.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .findings import Finding, Report
from .manifest import sha256_bytes, sha256_file

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MAX_NAME = 64
MAX_DESCRIPTION = 1024
MAX_COMPATIBILITY = 500
MAX_RESOURCES = 512
MAX_TOTAL_BYTES = 16_777_216
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _is_name_char(ch: str) -> bool:
    # Agent Skills allows unicode lowercase alphanumeric + hyphen.
    # Python's islower() is too narrow/loose in odd cases; use Unicode categories.
    return ch == "-" or (ch.isalnum() and (ch.islower() or ch.isdigit() or not ch.isalpha()))


def validate_skill_name(name: Any, *, dir_name: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    path = "frontmatter.name"
    if not isinstance(name, str) or not name:
        findings.append(Finding("error", "SKILL_NAME_INVALID", "name must be a non-empty string", path))
        return findings
    if len(name) > MAX_NAME:
        findings.append(Finding("error", "SKILL_NAME_INVALID", f"name exceeds {MAX_NAME} characters", path))
    if name.startswith("-") or name.endswith("-"):
        findings.append(Finding("error", "SKILL_NAME_INVALID", "name must not start or end with '-'", path))
    if "--" in name:
        findings.append(Finding("error", "SKILL_NAME_INVALID", "name must not contain '--'", path))
    # Unicode lowercase alphanumeric + hyphen.
    bad = [ch for ch in name if not (ch == "-" or (ch.isalnum() and (not ch.isalpha() or ch.lower() == ch)))]
    # stricter: reject any uppercase alpha
    if any(ch.isalpha() and ch != ch.lower() for ch in name):
        bad = True  # type: ignore[assignment]
    if bad:
        findings.append(
            Finding(
                "error",
                "SKILL_NAME_INVALID",
                "name may only contain lowercase letters, digits and hyphens",
                path,
            )
        )
    if dir_name is not None and name != dir_name:
        findings.append(
            Finding(
                "error",
                "SKILL_NAME_MISMATCH",
                f"name {name!r} must match parent directory {dir_name!r}",
                path,
            )
        )
    # also enforce the simple ASCII-safe profile as a warning-free pass when matched
    if not NAME_RE.match(name) and not any(ch.isalpha() and ch != ch.lower() for ch in name) and not bad:
        # unicode lowercase letters/digits are allowed by spec; accept.
        pass
    return findings


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse a narrow YAML frontmatter subset used by SKILL.md files.

    Supports: top-level scalar fields, `metadata:` string map, and
    `allowed-tools` as a scalar. This intentionally does not implement full
    YAML; it is enough for Agent Skills conformance and keeps the tool stdlib-only.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must begin with YAML frontmatter ('---')")
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        raise ValueError("frontmatter is not closed with '---'")

    data: dict[str, Any] = {}
    i = 1
    while i < end:
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith((" ", "\t")):
            raise ValueError(f"unexpected indentation in frontmatter: {line!r}")
        if ":" not in line:
            raise ValueError(f"invalid frontmatter line: {line!r}")
        key, raw = line.split(":", 1)
        key = key.strip()
        value = raw.strip()
        if key == "metadata":
            if value:
                # inline form not supported; keep simple
                raise ValueError("metadata must be a mapping block")
            meta: dict[str, str] = {}
            while i < end:
                mline = lines[i]
                if not mline.strip() or mline.lstrip().startswith("#"):
                    i += 1
                    continue
                if not mline.startswith((" ", "\t")):
                    break
                if ":" not in mline:
                    raise ValueError(f"invalid metadata line: {mline!r}")
                mk, mv = mline.split(":", 1)
                mk = mk.strip()
                mv = _unquote(mv.strip())
                if not isinstance(mv, str):
                    mv = str(mv)
                meta[mk] = mv
                i += 1
            data[key] = meta
            continue
        data[key] = _unquote(value)
    body = "\n".join(lines[end + 1 :])
    return data, body


def _unquote(value: str) -> Any:
    if value == "":
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        inner = value[1:-1]
        if value[0] == '"':
            inner = inner.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
        return inner
    # booleans/numbers are not expected; keep as strings except obvious ints not used
    return value


def validate_frontmatter(frontmatter: dict[str, Any], *, dir_name: str | None = None) -> Report:
    report = Report([])
    name = frontmatter.get("name")
    description = frontmatter.get("description")

    report.findings.extend(validate_skill_name(name, dir_name=dir_name))

    if not isinstance(description, str) or not description.strip():
        report.add(
            Finding(
                "error",
                "SKILL_DESCRIPTION_INVALID",
                "description must be a non-empty string",
                "frontmatter.description",
            )
        )
    elif len(description) > MAX_DESCRIPTION:
        report.add(
            Finding(
                "error",
                "SKILL_DESCRIPTION_INVALID",
                f"description exceeds {MAX_DESCRIPTION} characters",
                "frontmatter.description",
            )
        )

    if "compatibility" in frontmatter:
        compat = frontmatter["compatibility"]
        if not isinstance(compat, str) or not compat or len(compat) > MAX_COMPATIBILITY:
            report.add(
                Finding(
                    "error",
                    "SKILL_COMPAT_INVALID",
                    f"compatibility must be 1-{MAX_COMPATIBILITY} characters when present",
                    "frontmatter.compatibility",
                )
            )

    if "metadata" in frontmatter:
        meta = frontmatter["metadata"]
        if not isinstance(meta, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in meta.items()
        ):
            report.add(
                Finding(
                    "error",
                    "SKILL_METADATA_INVALID",
                    "metadata must be a map of string keys to string values",
                    "frontmatter.metadata",
                )
            )

    if "allowed-tools" in frontmatter and not isinstance(frontmatter["allowed-tools"], str):
        report.add(
            Finding(
                "error",
                "SKILL_ALLOWED_TOOLS_INVALID",
                "allowed-tools must be a space-separated string",
                "frontmatter.allowed-tools",
            )
        )

    return report


def _digest_hex(raw: bytes) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(raw).hexdigest()


def read_skill_markdown(skill_dir: Path) -> tuple[dict[str, Any], str, bytes]:
    skill_md = skill_dir / "SKILL.md"
    raw = skill_md.read_bytes()
    text = raw.decode("utf-8")
    frontmatter, body = parse_frontmatter(text)
    return frontmatter, body, raw


def list_skill_files(skill_dir: Path) -> list[Path]:
    """Return all files under skill_dir, sorted, excluding directories."""
    files = [p for p in skill_dir.rglob("*") if p.is_file()]
    return sorted(files, key=lambda p: p.relative_to(skill_dir).as_posix())


def build_skill_resources(skill_dir: Path, skill_path: str) -> list[dict[str, Any]]:
    """Build SEP-2640 SkillResource entries for every file in a skill dir."""
    resources: list[dict[str, Any]] = []
    for file_path in list_skill_files(skill_dir):
        rel = file_path.relative_to(skill_dir).as_posix()
        raw = file_path.read_bytes()
        resources.append(
            {
                "uri": f"skill://{skill_path}/{rel}",
                "digest": _digest_hex(raw),
                "size": len(raw),
            }
        )
    return resources


def build_skill_entry(skill_dir: Path, *, skill_path: str | None = None) -> dict[str, Any]:
    """Build a SEP-2640 Skill entry from a skill directory.

    `skill_path` defaults to the frontmatter name (single-segment). Callers that
    publish under an organizational prefix should pass e.g. `acme/billing/refunds`.
    """
    frontmatter, _, _ = read_skill_markdown(skill_dir)
    name = frontmatter.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError("frontmatter.name is required")
    resolved_path = skill_path or name
    if resolved_path.split("/")[-1] != name:
        raise ValueError(
            f"skill path final segment {resolved_path.split('/')[-1]!r} must equal name {name!r}"
        )
    resources = build_skill_resources(skill_dir, resolved_path)
    return {
        "uri": f"skill://{resolved_path}/SKILL.md",
        "frontmatter": frontmatter,
        "resources": resources,
    }


def verify_skill_directory(skill_dir: Path, *, expected_skill_path: str | None = None) -> Report:
    """Validate a skill directory against Agent Skills + SEP-2640 rules."""
    report = Report([])
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        report.add(Finding("error", "SKILL_MISSING", "SKILL.md is required", str(skill_dir)))
        return report

    try:
        frontmatter, body, _ = read_skill_markdown(skill_dir)
    except Exception as exc:  # parse errors are user-facing validation failures
        report.add(Finding("error", "SKILL_FRONTMATTER_INVALID", str(exc), str(skill_md)))
        return report

    dir_name = skill_dir.name
    fm_report = validate_frontmatter(frontmatter, dir_name=dir_name)
    report.findings.extend(fm_report.findings)

    if not body.strip():
        report.add(
            Finding(
                "warning",
                "SKILL_BODY_EMPTY",
                "SKILL.md body is empty; instructions will be useless",
                str(skill_md),
            )
        )

    name = frontmatter.get("name") if isinstance(frontmatter.get("name"), str) else dir_name
    skill_path = expected_skill_path or name
    final = skill_path.split("/")[-1]
    if isinstance(frontmatter.get("name"), str) and final != frontmatter["name"]:
        report.add(
            Finding(
                "error",
                "SKILL_PATH_MISMATCH",
                f"skill path final segment {final!r} must equal frontmatter name {frontmatter['name']!r}",
                skill_path,
            )
        )

    resources = build_skill_resources(skill_dir, skill_path)
    uris = [r["uri"] for r in resources]
    if len(uris) != len(set(uris)):
        report.add(Finding("error", "SKILL_RESOURCE_DUPLICATE", "resource URIs must be unique", skill_path))

    skill_uri = f"skill://{skill_path}/SKILL.md"
    if skill_uri not in uris:
        report.add(
            Finding(
                "error",
                "SKILL_RESOURCE_MISSING_SELF",
                "resources must include the SKILL.md entry itself",
                skill_path,
            )
        )

    if len(resources) > MAX_RESOURCES:
        report.add(
            Finding(
                "error",
                "SKILL_TOO_MANY_RESOURCES",
                f"{len(resources)} resources exceeds limit {MAX_RESOURCES}",
                skill_path,
            )
        )
    total = sum(int(r["size"]) for r in resources)
    if total > MAX_TOTAL_BYTES:
        report.add(
            Finding(
                "error",
                "SKILL_TOO_LARGE",
                f"total size {total} exceeds limit {MAX_TOTAL_BYTES}",
                skill_path,
            )
        )

    # verify digest/size are self-consistent (we just computed them, but keep the check
    # as a reusable invariant and to catch future refactors)
    for entry in resources:
        rel = entry["uri"].removeprefix(f"skill://{skill_path}/")
        file_path = skill_dir / Path(rel)
        raw = file_path.read_bytes()
        if len(raw) != entry["size"]:
            report.add(Finding("error", "SKILL_SIZE_MISMATCH", "size mismatch", entry["uri"]))
        if _digest_hex(raw) != entry["digest"]:
            report.add(Finding("error", "SKILL_DIGEST_MISMATCH", "digest mismatch", entry["uri"]))
        if not DIGEST_RE.match(entry["digest"]):
            report.add(Finding("error", "SKILL_DIGEST_INVALID", "invalid digest format", entry["uri"]))

    return report


def verify_declared_skills(source: Path, manifest: Any) -> Report:
    """Verify skills declared in a bundle manifest."""
    report = Report([])
    for skill in manifest.skills:
        # artifact.path is the SKILL.md path; the skill dir is its parent.
        skill_md = source / Path(skill.path)
        skill_dir = skill_md.parent
        resolved = skill_dir.resolve()
        try:
            resolved.relative_to(source.resolve())
        except ValueError:
            report.add(
                Finding("error", "PATH_UNSAFE", "skill path escapes bundle root", skill.path)
            )
            continue
        if not skill_dir.exists():
            report.add(Finding("error", "ARTIFACT_MISSING", "skill directory missing", skill.path))
            continue
        if not skill_md.exists():
            report.add(Finding("error", "SKILL_MISSING", "declared SKILL.md missing", skill.path))
            continue
        # use frontmatter name as default path; this also validates dir==name
        report.findings.extend(verify_skill_directory(skill_dir).findings)
    return report
