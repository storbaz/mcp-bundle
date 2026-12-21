"""Minimal stateless MCP stdio server exposing Agent Skills over SEP-2640.

Implements the 2026-07-28 (modern) protocol: no handshake, every request
carries `params._meta`, and capabilities are advertised via `server/discover`.
Only the methods needed for skills are implemented:

- server/discover
- skills/list, skills/get
- resources/list, resources/read
- resources/directory/read (gated behind `directoryRead: true`)

Reads are verified against the digests/sizes published in the skill entries.
Directory listings are a live observation and never extend a held skill manifest.
"""

from __future__ import annotations

import base64
import json
import mimetypes
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .skills import build_skill_entry, verify_skill_directory

PROTOCOL_VERSION = "2026-07-28"
META_PROTOCOL = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
EXTENSION_ID = "io.modelcontextprotocol/skills"
DEFAULT_TTL_MS = 300_000
CACHE_SCOPE = "public"
INTEGRITY_ERROR = 1001  # application-defined, outside JSON-RPC reserved range

TEXT_MIMES = {
    ".md": "text/markdown",
    ".txt": "text/plain",
    ".json": "application/json",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
    ".py": "text/x-python",
    ".js": "text/javascript",
    ".ts": "text/typescript",
    ".toml": "application/toml",
}


def _mime(path: Path) -> str:
    return TEXT_MIMES.get(path.suffix.lower()) or mimetypes.guess_type(path.name)[0] or "application/octet-stream"


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class SkillServer:
    """Stateless skill server."""

    def __init__(
        self,
        root: Path,
        *,
        server_name: str = "mcp-bundle-skills",
        page_size: int = 50,
    ) -> None:
        self.root = Path(root)
        self.page_size = max(1, page_size)
        self.server_info = {"name": server_name, "version": __version__}
        self.skills: list[dict[str, Any]] = []
        self.skill_entries: dict[str, dict[str, Any]] = {}
        self.resources: dict[str, dict[str, Any]] = {}
        self.directories: dict[str, Path] = {}
        self.skill_dirs: dict[Path, str] = {}  # skill dir -> URI prefix (skill://<path>)
        self._load_skills()

    def _load_skills(self) -> None:
        if not self.root.is_dir():
            return
        skill_files = sorted(self.root.rglob("SKILL.md"))
        if (self.root / "SKILL.md").is_file():
            # root is itself a skill directory
            skill_files = [self.root / "SKILL.md"]

        for skill_md in skill_files:
            skill_dir = skill_md.parent
            report = verify_skill_directory(skill_dir)
            if not report.ok:
                codes = ", ".join(sorted({f.code for f in report.errors}))
                print(f"skipping invalid skill {skill_dir}: {codes}", file=sys.stderr)
                continue
            try:
                rel = skill_md.parent.relative_to(self.root).as_posix()
            except ValueError:
                rel = skill_dir.name
            skill_path = rel if rel not in {"", "."} else skill_dir.name
            entry = build_skill_entry(skill_dir, skill_path=skill_path)
            uri = entry["uri"]
            self.skills.append(entry)
            self.skill_entries[uri] = entry
            self.skill_dirs[skill_dir] = f"skill://{skill_path}"
            self.directories[f"skill://{skill_path}"] = skill_dir
            for resource in entry["resources"]:
                res_uri = resource["uri"]
                rel_file = res_uri.removeprefix(f"skill://{skill_path}/")
                self.resources[res_uri] = {
                    "path": skill_dir / rel_file,
                    "mimeType": _mime(skill_dir / rel_file),
                    "skillUri": uri,
                    "digest": resource["digest"],
                    "size": resource["size"],
                }
            for child in sorted(skill_dir.rglob("*")):
                if not child.is_dir() or child.is_symlink():
                    continue
                try:
                    child.resolve().relative_to(self.root.resolve())
                except ValueError:
                    continue
                rel = child.relative_to(skill_dir).as_posix()
                self.directories[f"skill://{skill_path}/{rel}"] = child

    def _meta(self) -> dict[str, Any]:
        return {META_SERVER_INFO: self.server_info}

    def _result(self, result_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        result = {**result, "resultType": "complete"}
        result.setdefault("_meta", {}).update(self._meta())
        return {"jsonrpc": "2.0", "id": result_id, "result": result}

    @staticmethod
    def _error(result_id: Any, error: RpcError) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": error.code, "message": error.message}
        if error.data is not None:
            payload["data"] = error.data
        return {"jsonrpc": "2.0", "id": result_id, "error": payload}

    def _validate_meta(self, params: dict[str, Any]) -> None:
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            raise RpcError(-32602, "missing required params._meta")
        if not isinstance(meta.get(META_PROTOCOL), str):
            raise RpcError(-32602, f"missing required {META_PROTOCOL}")
        if meta[META_PROTOCOL] != PROTOCOL_VERSION:
            raise RpcError(
                -32022,
                "Unsupported protocol version",
                {"supported": [PROTOCOL_VERSION], "requested": meta[META_PROTOCOL]},
            )
        if META_CLIENT_CAPS not in meta:
            raise RpcError(-32602, f"missing required {META_CLIENT_CAPS}")
        if not isinstance(meta[META_CLIENT_CAPS], dict):
            raise RpcError(-32602, f"{META_CLIENT_CAPS} must be an object")

    def handle(self, message: Any) -> dict[str, Any] | None:
        """Handle one JSON-RPC message. Notifications return None."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error(None, RpcError(-32600, "Invalid Request"))

        has_id = "id" in message
        result_id = message.get("id")
        if not has_id:
            return None  # notification

        try:
            method = message.get("method")
            if not isinstance(method, str):
                raise RpcError(-32600, "Invalid Request: method must be a string")
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise RpcError(-32602, "params must be an object")
            self._validate_meta(params)
            handler: Callable[[dict[str, Any]], dict[str, Any]] = {
                "server/discover": self._discover,
                "skills/list": self._list_skills,
                "skills/get": self._get_skill,
                "resources/list": self._list_resources,
                "resources/read": self._read_resource,
                "resources/directory/read": self._read_directory,
                "ping": lambda _: {},
            }.get(method, self._unknown_method)  # type: ignore[assignment]
            return self._result(result_id, handler(params))
        except RpcError as exc:
            return self._error(result_id, exc)

    @staticmethod
    def _unknown_method(_: dict[str, Any]) -> dict[str, Any]:
        raise RpcError(-32601, "Method not found")

    def _discover(self, _: dict[str, Any]) -> dict[str, Any]:
        return {
            "supportedVersions": [PROTOCOL_VERSION],
            "capabilities": {
                "resources": {},
                "extensions": {EXTENSION_ID: {"directoryRead": True}},
            },
            "_meta": self._meta(),
            "instructions": "Serves Agent Skills as SEP-2640 resources. Reads are digest-verified.",
            "ttlMs": 3_600_000,
            "cacheScope": CACHE_SCOPE,
        }

    @staticmethod
    def _decode_cursor(cursor: Any) -> int:
        if cursor is None:
            return 0
        if not isinstance(cursor, str):
            raise RpcError(-32602, "cursor must be a string")
        try:
            value = int(base64.urlsafe_b64decode(cursor.encode()).decode())
        except Exception as exc:
            raise RpcError(-32602, "invalid cursor") from exc
        if value < 0:
            raise RpcError(-32602, "invalid cursor")
        return value

    @staticmethod
    def _encode_cursor(index: int) -> str:
        return base64.urlsafe_b64encode(str(index).encode()).decode()

    def _list_skills(self, params: dict[str, Any]) -> dict[str, Any]:
        start = self._decode_cursor(params.get("cursor"))
        page = self.skills[start : start + self.page_size]
        end = start + len(page)
        result: dict[str, Any] = {
            "skills": page,
            "ttlMs": DEFAULT_TTL_MS,
            "cacheScope": CACHE_SCOPE,
        }
        if end < len(self.skills):
            result["nextCursor"] = self._encode_cursor(end)
        return result

    def _get_skill(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(-32602, "uri must be a string")
        entry = self.skill_entries.get(uri)
        if entry is None:
            raise RpcError(-32602, f"unknown skill URI: {uri}")
        return {
            "skill": entry,
            "ttlMs": DEFAULT_TTL_MS,
            "cacheScope": CACHE_SCOPE,
        }

    def _list_resources(self, params: dict[str, Any]) -> dict[str, Any]:
        start = self._decode_cursor(params.get("cursor"))
        uris = sorted(self.resources)
        page = uris[start : start + self.page_size]
        resources = [
            {
                "uri": uri,
                "name": Path(uri).name,
                "mimeType": self.resources[uri]["mimeType"],
            }
            for uri in page
        ]
        end = start + len(page)
        result: dict[str, Any] = {
            "resources": resources,
            "ttlMs": DEFAULT_TTL_MS,
            "cacheScope": CACHE_SCOPE,
        }
        if end < len(uris):
            result["nextCursor"] = self._encode_cursor(end)
        return result

    def _read_directory(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(-32602, "uri must be a string")
        uri = uri.rstrip("/")
        directory = self.directories.get(uri)
        if directory is None or not directory.is_dir():
            raise RpcError(-32602, f"unknown or non-directory resource URI: {uri}")
        try:
            directory.resolve().relative_to(self.root.resolve())
        except ValueError as exc:
            raise RpcError(-32602, "directory escapes server root") from exc

        start = self._decode_cursor(params.get("cursor"))
        children = [
            child
            for child in sorted(directory.iterdir(), key=lambda p: (not p.is_dir(), p.name))
            if not child.is_symlink()
        ]
        page = children[start : start + self.page_size]
        resources: list[dict[str, str]] = []
        for child in page:
            if child.is_dir():
                child_uri = f"{uri}/{child.name}"
                mime = "inode/directory"
            else:
                owner: Path | None = None
                for skill_dir in self.skill_dirs:
                    try:
                        child.resolve().relative_to(skill_dir.resolve())
                    except ValueError:
                        continue
                    if owner is None or len(skill_dir.parts) > len(owner.parts):
                        owner = skill_dir
                if owner is None:
                    continue
                child_uri = f"{self.skill_dirs[owner]}/{child.relative_to(owner).as_posix()}"
                mime = _mime(child)
            resources.append({"uri": child_uri, "name": child.name, "mimeType": mime})

        end = start + len(page)
        result: dict[str, Any] = {
            "resources": resources,
            "ttlMs": DEFAULT_TTL_MS,
            "cacheScope": CACHE_SCOPE,
        }
        if end < len(children):
            result["nextCursor"] = self._encode_cursor(end)
        return result

    def _read_resource(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise RpcError(-32602, "uri must be a string")
        resource = self.resources.get(uri)
        if resource is None:
            raise RpcError(-32602, f"unknown resource URI: {uri}")

        path: Path = resource["path"]
        try:
            path.resolve().relative_to(self.root.resolve())
        except ValueError as exc:
            raise RpcError(-32602, "resource path escapes server root") from exc
        raw = path.read_bytes()
        if len(raw) != resource["size"]:
            raise RpcError(INTEGRITY_ERROR, f"size mismatch for {uri}")
        import hashlib
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if digest != resource["digest"]:
            raise RpcError(INTEGRITY_ERROR, f"digest mismatch for {uri}")

        mime = resource["mimeType"]
        if mime.startswith("text/") or mime in {
            "application/json",
            "application/yaml",
            "application/toml",
            "text/x-python",
            "text/javascript",
            "text/typescript",
        }:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RpcError(INTEGRITY_ERROR, f"resource is not valid UTF-8: {uri}") from exc
            content = {"uri": uri, "mimeType": mime, "text": text}
        else:
            content = {
                "uri": uri,
                "mimeType": mime,
                "blob": base64.b64encode(raw).decode("ascii"),
            }
        return {"contents": [content]}

    def serve(self) -> None:
        """Read newline-delimited JSON-RPC from stdin and write replies to stdout."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                reply: dict[str, Any] | None = self._error(None, RpcError(-32700, "Parse error", str(exc)))
            else:
                reply = self.handle(message)
            if reply is not None:
                sys.stdout.write(json.dumps(reply, ensure_ascii=False, separators=(",", ":")) + "\n")
                sys.stdout.flush()
