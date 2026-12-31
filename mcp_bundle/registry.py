"""Verification badges and a minimal local registry for mcp-bundle.

The badge is a small JSON document derived from ``verify_bundle``. It is safe to
embed in a README or a registry page: it contains no local paths and no secrets,
only the canonical manifest fingerprint, the capability summary and the checks
that were run. The registry is deliberately a plain JSON file so it can be
served from any static host (or committed next to the bundles it tracks).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__
from .manifest import canonical_bytes, load_raw, parse_manifest, sha256_bytes, sha256_file
from .rugpull import compare_raw
from .verify import verify_bundle

BADGE_FORMAT = "io.modelcontextprotocol.bundle/badge/0.1"
REGISTRY_FORMAT = "io.modelcontextprotocol.bundle/registry/0.1"
DEFAULT_REGISTRY = "registry.json"
DEFAULT_INDEX = "index.html"


class RegistryError(ValueError):
    """Raised when a bundle cannot be registered or a lookup is inconsistent."""


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def manifest_fingerprint(root: Path) -> str:
    """Canonical manifest digest (the same value used by ``sha256-pin``)."""
    return sha256_bytes(canonical_bytes(load_raw(Path(root))))


def _content_digest(manifest: Any) -> str:
    lines = sorted(f"{a.path}\0{a.sha256.lower().strip()}" for a in manifest.artifacts)
    return sha256_bytes("\n".join(lines).encode("utf-8"))


def build_badge(
    root: Path,
    *,
    strict: bool = False,
    base_url: str = "",
    now: str | None = None,
    trust_store: Path | str | None = None,
) -> dict[str, Any]:
    """Verify a bundle and return a portable badge document.

    Raises ``RegistryError`` if the bundle has errors, or warnings when
    ``strict`` is set. ``now`` exists for reproducible tests. An Ed25519
    signature only counts as authenticated with a ``trust_store`` that pins its key.
    """
    root = Path(root)
    report = verify_bundle(root, trust_store=trust_store)
    if report.errors:
        details = "; ".join(f.code for f in report.errors)
        raise RegistryError(f"bundle verification failed: {details}")
    if strict and report.warnings:
        details = "; ".join(f.code for f in report.warnings)
        raise RegistryError(f"bundle has warnings (--strict): {details}")

    raw = load_raw(root)
    manifest = parse_manifest(raw)
    fingerprint = sha256_bytes(canonical_bytes(raw))
    codes = sorted({f.code for f in report.findings})
    signatures = raw.get("signatures") or []
    algorithms = sorted(
        {str(s.get("algorithm", "")) for s in signatures if s.get("algorithm")}
    )
    key_ids = sorted({str(s.get("keyId", "")) for s in signatures if s.get("keyId")})
    # ED25519_OK alone is not enough: anyone can sign with a key of their own.
    authenticated = any(
        f.code in {"HMAC_OK", "TRUST_KEY_PINNED"} for f in report.findings
    )
    integrity_pinned = any(f.code == "PIN_OK" for f in report.findings)

    badge: dict[str, Any] = {
        "format": BADGE_FORMAT,
        "name": manifest.name,
        "version": manifest.version,
        "status": "verified-strict" if strict else "verified",
        "fingerprint": fingerprint,
        "contentDigest": _content_digest(manifest),
        "checks": {
            "errors": len(report.errors),
            "warnings": len(report.warnings),
            "codes": codes,
        },
        "signature": {
            "algorithms": algorithms,
            "keyIds": key_ids,
            "authenticated": authenticated,
            "integrityPinned": integrity_pinned,
        },
        "capabilities": {
            "skills": [a.id for a in manifest.skills],
            "subagents": [a.id for a in manifest.subagents],
            "tools": [
                f"{server.id}.{tool.name}"
                for server in manifest.servers
                for tool in server.tools
            ],
            "outbound": list(manifest.allow_outbound),
            "env": sorted({name for server in manifest.servers for name in server.env}),
        },
        "verifiedAt": now or _utcnow(),
        "tool": {"name": "mcp-bundle", "version": __version__},
    }

    if base_url:
        slug = quote(f"{manifest.name}@{manifest.version}", safe="")
        base = base_url.rstrip("/")
        badge["badgeUrl"] = f"{base}/badges/{slug}.svg"
        badge["verifyUrl"] = f"{base}/registry/{slug}.html"
    return badge


def render_svg(badge: dict[str, Any]) -> str:
    """Render a self-contained shields-style SVG (no external assets)."""
    status = str(badge.get("status", "verified"))
    color = "#2ea043" if badge.get("signature", {}).get("authenticated") else "#1f6feb"
    left_width = 78
    right_width = max(74, len(status) * 7 + 22)
    total = left_width + right_width
    title = f"{badge.get('name', '')}@{badge.get('version', '')} fingerprint {badge.get('fingerprint', '')}"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" '
        f'aria-label="mcp bundle {escape(status, quote=True)}">'
        f"<title>{escape(title)}</title>"
        f'<rect width="{left_width}" height="20" fill="#555"/>'
        f'<rect x="{left_width}" width="{right_width}" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" '
        f'font-size="11">'
        f'<text x="{left_width // 2}" y="14">mcp bundle</text>'
        f'<text x="{left_width + right_width // 2}" y="14">{escape(status)}</text>'
        f"</g></svg>\n"
    )


def render_markdown(badge: dict[str, Any]) -> str:
    """Markdown snippet for a README; falls back to local artifact names."""
    status = str(badge.get("status", "verified"))
    image = str(badge.get("badgeUrl", "badge.svg"))
    target = str(badge.get("verifyUrl", "registry.html"))
    return f"[![MCP bundle: {status}]({image})]({target})"


def empty_registry() -> dict[str, Any]:
    return {"format": REGISTRY_FORMAT, "entries": []}


def load_registry(path: Path | str) -> dict[str, Any]:
    """Load a registry file, returning an empty one when it does not exist."""
    file = Path(path)
    if not file.exists():
        return empty_registry()
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RegistryError(f"invalid registry JSON in {file}: {exc}") from exc
    if not isinstance(data, dict) or data.get("format") != REGISTRY_FORMAT:
        raise RegistryError(f"unsupported registry format in {file}")
    if not isinstance(data.get("entries"), list):
        raise RegistryError(f"registry entries must be a list in {file}")
    return data


def save_registry(path: Path | str, data: dict[str, Any]) -> Path:
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return file


def _key(name: str, version: str) -> str:
    return f"{name}@{version}"


def _find_entry(entries: list[dict[str, Any]], key: str) -> int | None:
    return next((i for i, e in enumerate(entries) if e.get("key") == key), None)


def add_entry(
    registry_path: Path | str,
    root: Path,
    *,
    strict: bool = False,
    base_url: str = "",
    source_url: str = "",
    package: Path | str | None = None,
    force: bool = False,
    now: str | None = None,
    trust_store: Path | str | None = None,
) -> dict[str, Any]:
    """Verify a bundle and add (or replace) its entry in the registry."""
    badge = build_badge(
        root, strict=strict, base_url=base_url, now=now, trust_store=trust_store
    )
    key = _key(badge["name"], badge["version"])
    registry = load_registry(registry_path)
    entry: dict[str, Any] = {
        "key": key,
        "name": badge["name"],
        "version": badge["version"],
        "fingerprint": badge["fingerprint"],
        "contentDigest": badge["contentDigest"],
        "packageSha256": sha256_file(Path(package)) if package else None,
        "sourceUrl": source_url or None,
        "registeredAt": badge["verifiedAt"],
        "badge": badge,
        "manifest": load_raw(Path(root)),
    }
    index = _find_entry(registry["entries"], key)
    if index is not None and not force:
        raise RegistryError(f"{key} is already registered (use --force)")
    if index is None:
        registry["entries"].append(entry)
    else:
        registry["entries"][index] = entry
    save_registry(registry_path, registry)
    return entry


def list_entries(registry_path: Path | str) -> list[dict[str, Any]]:
    return list(load_registry(registry_path)["entries"])


def check_entry(
    registry_path: Path | str,
    root: Path,
    *,
    package: Path | str | None = None,
) -> dict[str, Any]:
    """Compare a bundle on disk with its registered baseline."""
    badge = build_badge(root)
    key = _key(badge["name"], badge["version"])
    entry = next(
        (e for e in load_registry(registry_path)["entries"] if e.get("key") == key), None
    )
    if entry is None:
        raise RegistryError(f"not registered: {key}")

    fingerprint_ok = entry.get("fingerprint") == badge["fingerprint"]
    content_ok = entry.get("contentDigest") == badge["contentDigest"]
    package_ok: bool | None = None
    if entry.get("packageSha256"):
        if package is None:
            package_ok = False
        else:
            package_ok = sha256_file(Path(package)) == entry["packageSha256"]

    drift = compare_raw(entry.get("manifest", {}), load_raw(Path(root)))
    blocking = [f for f in drift.findings if f.severity in {"error", "warning"}]
    return {
        "ok": fingerprint_ok and content_ok and package_ok is not False and not blocking,
        "key": key,
        "registeredFingerprint": entry.get("fingerprint"),
        "currentFingerprint": badge["fingerprint"],
        "fingerprintMatches": fingerprint_ok,
        "contentMatches": content_ok,
        "packageMatches": package_ok,
        "drift": drift.as_dict(),
    }


def render_index(
    registry_path: Path | str,
    out_path: Path | str = DEFAULT_INDEX,
    *,
    base_url: str = "",
) -> Path:
    """Render a static, self-contained HTML index of registered bundles."""
    entries = list_entries(registry_path)
    cards: list[str] = []
    for entry in entries:
        badge = entry.get("badge", {})
        caps = badge.get("capabilities", {})
        tools = ", ".join(caps.get("tools", [])) or "—"
        outbound = ", ".join(caps.get("outbound", [])) or "—"
        source = entry.get("sourceUrl")
        link = (
            f'<a href="{escape(str(source), quote=True)}">source</a>'
            if source
            else "source: local"
        )
        cards.append(
            "<article>"
            + render_svg(badge)
            + f'<h2>{escape(str(entry.get("key", "")), quote=True)}</h2>'
            + f'<p class="fp">fingerprint <code>{escape(str(entry.get("fingerprint", "")))}</code></p>'
            + f"<p>tools: {escape(tools)}</p>"
            + f"<p>outbound: {escape(outbound)}</p>"
            + f"<p>{link}</p>"
            + "</article>"
        )
    body = "\n".join(cards) or "<p>No bundles registered yet.</p>"
    html = (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>mcp-bundle registry</title>"
        "<style>"
        "body{font:14px system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;"
        "color:#222}article{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}"
        ".fp{overflow-wrap:anywhere}code{font-size:12px}"
        "</style></head><body>"
        "<h1>mcp-bundle registry</h1>"
        f"<p>Static index generated from {escape(DEFAULT_REGISTRY)}. "
        "Each badge is reproducible with <code>mcp-bundle badge</code>.</p>"
        f"{body}"
        "</body></html>\n"
    )
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out
