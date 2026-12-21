"""End-to-end tests for the stateless MCP skills stdio server."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mcp_bundle.skill_server import (
    EXTENSION_ID,
    INTEGRITY_ERROR,
    META_CLIENT_CAPS,
    META_CLIENT_INFO,
    META_PROTOCOL,
    PROTOCOL_VERSION,
    SkillServer,
)


def make_request(method: str, params: dict | None = None, *, request_id=1, meta=True) -> dict:
    params = dict(params or {})
    if meta:
        params["_meta"] = {
            META_PROTOCOL: PROTOCOL_VERSION,
            META_CLIENT_CAPS: {},
            META_CLIENT_INFO: {"name": "test-client", "version": "1.0.0"},
        }
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


class SkillServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "skills"
        self.add_skill("demo-skill")
        self.server = SkillServer(self.root)

    def add_skill(self, name: str) -> Path:
        skill_dir = self.root / name
        skill_dir.mkdir(parents=True, exist_ok=True)
        (skill_dir / "SKILL.md").write_text(
            f"---\nname: {name}\ndescription: Test skill {name}.\n---\n# {name}\n",
            encoding="utf-8",
        )
        return skill_dir

    def test_discover_advertises_skills_extension(self) -> None:
        reply = self.server.handle(make_request("server/discover"))
        result = reply["result"]
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["supportedVersions"], [PROTOCOL_VERSION])
        self.assertEqual(result["capabilities"]["resources"], {})
        self.assertEqual(result["capabilities"]["extensions"][EXTENSION_ID], {"directoryRead": True})
        self.assertIn("ttlMs", result)
        self.assertEqual(result["cacheScope"], "public")

    def test_list_and_get_skill(self) -> None:
        listed = self.server.handle(make_request("skills/list"))["result"]
        self.assertEqual(listed["resultType"], "complete")
        self.assertEqual(len(listed["skills"]), 1)
        uri = listed["skills"][0]["uri"]
        self.assertEqual(uri, "skill://demo-skill/SKILL.md")
        self.assertEqual(listed["skills"][0]["frontmatter"]["name"], "demo-skill")

        got = self.server.handle(make_request("skills/get", {"uri": uri}))["result"]
        self.assertEqual(got["skill"], listed["skills"][0])

        missing = self.server.handle(make_request("skills/get", {"uri": "skill://nope/SKILL.md"}))
        self.assertEqual(missing["error"]["code"], -32602)

    def test_resources_list_and_verified_read(self) -> None:
        skill_dir = self.root / "demo-skill"
        (skill_dir / "references").mkdir()
        (skill_dir / "references" / "REF.md").write_text("reference\n", encoding="utf-8")
        server = SkillServer(self.root)

        resources = server.handle(make_request("resources/list"))["result"]["resources"]
        uris = {r["uri"] for r in resources}
        self.assertIn("skill://demo-skill/SKILL.md", uris)
        self.assertIn("skill://demo-skill/references/REF.md", uris)

        reply = server.handle(
            make_request("resources/read", {"uri": "skill://demo-skill/references/REF.md"})
        )
        raw = (skill_dir / "references" / "REF.md").read_bytes()
        self.assertEqual(reply["result"]["contents"][0]["text"], raw.decode("utf-8"))
        self.assertEqual(reply["result"]["contents"][0]["mimeType"], "text/markdown")

        # tampering after publishing must be detected
        (skill_dir / "references" / "REF.md").write_text("tampered\n", encoding="utf-8")
        bad = server.handle(
            make_request("resources/read", {"uri": "skill://demo-skill/references/REF.md"})
        )
        self.assertEqual(bad["error"]["code"], INTEGRITY_ERROR)

    def test_directory_read_and_stale_child_semantics(self) -> None:
        skill_dir = self.root / "demo-skill"
        (skill_dir / "references").mkdir()
        (skill_dir / "references" / "REF.md").write_text("reference\n", encoding="utf-8")
        server = SkillServer(self.root)

        root_reply = server.handle(
            make_request("resources/directory/read", {"uri": "skill://demo-skill"})
        )["result"]
        children = {(r["uri"], r["mimeType"]) for r in root_reply["resources"]}
        self.assertIn(("skill://demo-skill/SKILL.md", "text/markdown"), children)
        self.assertIn(("skill://demo-skill/references", "inode/directory"), children)

        sub = server.handle(
            make_request("resources/directory/read", {"uri": "skill://demo-skill/references"})
        )["result"]
        self.assertEqual([r["uri"] for r in sub["resources"]], ["skill://demo-skill/references/REF.md"])
        self.assertEqual(sub["cacheScope"], "public")
        self.assertIn("ttlMs", sub)

        bad = server.handle(
            make_request("resources/directory/read", {"uri": "skill://demo-skill/SKILL.md"})
        )
        self.assertEqual(bad["error"]["code"], -32602)

        # A file added after the host obtained its entry is a live observation,
        # but it is not part of the held manifest and must not be readable.
        (skill_dir / "references" / "NEW.md").write_text("new\n", encoding="utf-8")
        live = server.handle(
            make_request("resources/directory/read", {"uri": "skill://demo-skill/references"})
        )["result"]
        self.assertIn("skill://demo-skill/references/NEW.md", [r["uri"] for r in live["resources"]])
        denied = server.handle(
            make_request("resources/read", {"uri": "skill://demo-skill/references/NEW.md"})
        )
        self.assertEqual(denied["error"]["code"], -32602)

    def test_missing_meta_and_unsupported_version(self) -> None:
        bad = self.server.handle(make_request("skills/list", meta=False))
        self.assertEqual(bad["error"]["code"], -32602)

        params = {"_meta": {META_PROTOCOL: "1900-01-01", META_CLIENT_CAPS: {}}}
        bad = self.server.handle(
            {"jsonrpc": "2.0", "id": 3, "method": "skills/list", "params": params}
        )
        self.assertEqual(bad["error"]["code"], -32022)
        self.assertEqual(bad["error"]["data"]["supported"], [PROTOCOL_VERSION])

    def test_pagination(self) -> None:
        self.add_skill("second-skill")
        server = SkillServer(self.root, page_size=1)
        first = server.handle(make_request("skills/list"))["result"]
        self.assertEqual(len(first["skills"]), 1)
        self.assertIn("nextCursor", first)
        second = server.handle(
            make_request("skills/list", {"cursor": first["nextCursor"]}, request_id=2)
        )["result"]
        self.assertEqual(len(second["skills"]), 1)
        self.assertNotIn("nextCursor", second)
        self.assertNotEqual(first["skills"][0]["uri"], second["skills"][0]["uri"])

    def test_notification_returns_none(self) -> None:
        self.assertIsNone(self.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_unknown_method(self) -> None:
        reply = self.server.handle(make_request("tools/list"))
        self.assertEqual(reply["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
