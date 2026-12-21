"""Badge and minimal registry tests: python -m unittest discover -s tests -v"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

from mcp_bundle.cli import cmd_init, cmd_sign
from mcp_bundle.manifest import load_raw
from mcp_bundle.registry import (
    BADGE_FORMAT,
    RegistryError,
    add_entry,
    build_badge,
    check_entry,
    list_entries,
    manifest_fingerprint,
    render_index,
    render_markdown,
    render_svg,
)
from mcp_bundle.manifest import sha256_file


class RegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "bundle"
        self.registry = Path(self.tmp.name) / "registry.json"
        self.assertEqual(
            cmd_init(Namespace(path=str(self.root), name="@test/hello", force=False)), 0
        )
        self.assertEqual(
            cmd_sign(Namespace(path=str(self.root), key_id="ci", hmac=False)), 0
        )

    def _codes(self) -> set[str]:
        from mcp_bundle.verify import verify_bundle

        return {f.code for f in verify_bundle(self.root).findings}

    def test_badge_is_portable_and_reflects_signature(self) -> None:
        badge = build_badge(self.root, now="2026-12-21T00:00:00Z")
        self.assertEqual(badge["format"], BADGE_FORMAT)
        self.assertEqual(badge["name"], "@test/hello")
        self.assertEqual(badge["version"], "0.1.0")
        self.assertEqual(badge["verifiedAt"], "2026-12-21T00:00:00Z")
        self.assertEqual(badge["fingerprint"], manifest_fingerprint(self.root))
        self.assertTrue(badge["signature"]["integrityPinned"])
        self.assertFalse(badge["signature"]["authenticated"])
        self.assertIn("echo.echo_message", badge["capabilities"]["tools"])
        self.assertNotIn(self.tmp.name, json.dumps(badge))
        self.assertTrue(render_svg(badge).startswith("<svg"))
        self.assertIn("MCP bundle", render_markdown(badge))

    def test_hmac_badge_is_authenticated(self) -> None:
        os.environ["MCP_BUNDLE_SIGNING_KEY"] = "test-secret"
        self.addCleanup(os.environ.pop, "MCP_BUNDLE_SIGNING_KEY", None)
        self.assertEqual(
            cmd_sign(Namespace(path=str(self.root), key_id="ci", hmac=True)), 0
        )
        badge = build_badge(self.root)
        self.assertTrue(badge["signature"]["authenticated"])
        self.assertIn("hmac-sha256", badge["signature"]["algorithms"])
        self.assertIn("#2ea043", render_svg(badge))

    def test_badge_refuses_failed_verification(self) -> None:
        skill = self.root / "skills" / "hello" / "SKILL.md"
        skill.write_text(skill.read_text(encoding="utf-8") + "\nEdited.\n", encoding="utf-8")
        with self.assertRaises(RegistryError):
            build_badge(self.root)

    def test_strict_badge_refuses_warnings(self) -> None:
        raw = load_raw(self.root)
        raw["servers"][0]["env"] = ["API_KEY"]
        (self.root / "bundle.json").write_text(json.dumps(raw), encoding="utf-8")
        cmd_sign(Namespace(path=str(self.root), key_id="ci", hmac=False))
        self.assertIn("ENV_SECRET_PASSTHROUGH", self._codes())
        self.assertEqual(build_badge(self.root)["checks"]["warnings"], 1)
        with self.assertRaises(RegistryError):
            build_badge(self.root, strict=True)

    def test_registry_add_list_check_and_render(self) -> None:
        package = Path(self.tmp.name) / "demo.mcpb"
        package.write_bytes(b"binary-placeholder")
        entry = add_entry(
            self.registry,
            self.root,
            source_url="https://example.com/demo",
            package=package,
            now="2026-12-21T00:00:00Z",
        )
        self.assertEqual(entry["key"], "@test/hello@0.1.0")
        self.assertEqual(entry["packageSha256"], sha256_file(package))
        self.assertEqual(entry["manifest"]["name"], "@test/hello")
        self.assertEqual(len(list_entries(self.registry)), 1)

        result = check_entry(self.registry, self.root, package=package)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["fingerprintMatches"])
        self.assertTrue(result["contentMatches"])
        self.assertTrue(result["packageMatches"])

        index = render_index(self.registry, Path(self.tmp.name) / "index.html")
        html = index.read_text(encoding="utf-8")
        self.assertIn("@test/hello@0.1.0", html)
        self.assertIn("<svg", html)
        self.assertIn("https://example.com/demo", html)

        raw = load_raw(self.root)
        raw["description"] = "changed after registration"
        (self.root / "bundle.json").write_text(json.dumps(raw), encoding="utf-8")
        cmd_sign(Namespace(path=str(self.root), key_id="ci", hmac=False))
        drifted = check_entry(self.registry, self.root, package=package)
        self.assertFalse(drifted["ok"])
        self.assertFalse(drifted["fingerprintMatches"])

    def test_duplicate_registration_requires_force(self) -> None:
        add_entry(self.registry, self.root)
        with self.assertRaises(RegistryError):
            add_entry(self.registry, self.root)
        add_entry(self.registry, self.root, force=True)
        self.assertEqual(len(list_entries(self.registry)), 1)

    def test_check_unknown_bundle_fails(self) -> None:
        with self.assertRaises(RegistryError):
            check_entry(self.registry, self.root)


if __name__ == "__main__":
    unittest.main()
