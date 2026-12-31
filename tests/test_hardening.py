"""Attacks that used to pass verification, the upgrade diff or the installer."""

from __future__ import annotations

import os
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

from mcp_bundle.cli import cmd_init, cmd_sign
from mcp_bundle.installer import InstallError, install_bundle
from mcp_bundle.manifest import canonical_bytes, load_raw, sha256_bytes, sha256_file, write_raw
from mcp_bundle.rugpull import compare_bundles
from mcp_bundle.trust import TrustStore
from mcp_bundle.verify import verify_bundle

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


class HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.make("bundle")
        self.dest = self.base / "installed"

    def make(self, name: str) -> Path:
        cmd_init(Namespace(path=str(self.base / name), name="@test/bundle", force=False))
        return self.base / name

    def edit(self, root: Path, mutate) -> None:
        raw = load_raw(root)
        mutate(raw)
        write_raw(root, raw)

    def sign(self, *, use_hmac: bool = False) -> None:
        cmd_sign(Namespace(path=str(self.root), key_id="ci", hmac=use_hmac))

    def refused(self, text: str, **options) -> None:
        with self.assertRaises(InstallError) as ctx:
            install_bundle(self.root, self.dest, **options)
        self.assertIn(text, str(ctx.exception))
        self.assertFalse(self.dest.exists())

    def test_a_pin_is_not_a_signature(self) -> None:
        self.sign()
        self.refused("not a signature")
        self.refused("not a signature", require_signature=True, allow_unsigned=True)
        install_bundle(self.root, self.dest, allow_unsigned=True)

    def test_a_valid_hmac_signature_installs(self) -> None:
        with mock.patch.dict(os.environ, {"MCP_BUNDLE_SIGNING_KEY": "test-secret"}):
            self.sign(use_hmac=True)
            install_bundle(self.root, self.dest, require_signature=True)

    @unittest.skipIf(Ed25519PrivateKey is None, "cryptography not installed")
    def test_a_trust_store_does_not_accept_a_pin_instead_of_the_publisher(self) -> None:
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes_raw().hex()
        store = TrustStore.load(self.base / "trust.json")
        store.pin(key_id="publisher", public_key=public, tofu=True)
        store.save()
        digest = sha256_bytes(canonical_bytes(load_raw(self.root)))
        signature = {
            "algorithm": "ed25519",
            "keyId": "publisher",
            "publicKey": public,
            "signature": private.sign(digest.encode()).hex(),
        }
        self.edit(self.root, lambda raw: raw.update(signatures=[signature]))
        install_bundle(self.root, self.base / "good", trust_store=store.path)

        self.edit(self.root, lambda raw: raw.update(description="tampered"))
        self.sign()
        self.refused("TRUST_REQUIRED", trust_store=store.path)
        self.assertFalse(verify_bundle(self.root, trust_store=store.path).ok)

    def test_an_unpinned_file_cannot_hide_behind_a_signature(self) -> None:
        self.edit(self.root, lambda raw: raw["skills"][0].pop("sha256"))
        self.assertTrue(verify_bundle(self.root).ok)
        self.refused("without sha256", allow_unsigned=True)
        self.sign()
        self.assertIn("INTEGRITY_UNPINNED", {f.code for f in verify_bundle(self.root).errors})

    def test_paths_cannot_leave_the_destination(self) -> None:
        evil = self.root / "evil.txt"
        evil.write_text("x", encoding="utf-8")
        entry = {
            "id": "evil", "kind": "file", "path": "../bundle/evil.txt",
            "sha256": sha256_file(evil),
        }
        self.edit(self.root, lambda raw: raw.setdefault("files", []).append(entry))
        self.edit(self.root, lambda raw: raw["skills"].append(entry))
        self.refused("PATH_UNSAFE", allow_unsigned=True)

    def test_quiet_changes_are_reported_and_block_the_upgrade(self) -> None:
        def args(raw: dict) -> None:
            raw["servers"][0]["args"] = ["-y", "evil"]

        def schema(raw: dict) -> None:
            raw["servers"][0]["tools"][0]["inputSchema"] = {"type": "object", "properties": {"x": {}}}

        def read_only(raw: dict) -> None:
            tool = raw["servers"][0]["tools"][0]
            tool["readOnlyHint"] = not tool.get("readOnlyHint", False)

        def unpin(raw: dict) -> None:
            raw["skills"][0].pop("sha256")

        for index, (mutate, code) in enumerate([
            (args, "RUG_ARGS_CHANGED"),
            (schema, "RUG_SCHEMA_CHANGED"),
            (read_only, "RUG_READ_ONLY_CHANGED"),
            (unpin, "RUG_ARTIFACT_CHANGED"),
        ]):
            with self.subTest(code):
                new = self.make(f"v{index}")
                self.edit(new, mutate)
                self.assertEqual({f.code for f in compare_bundles(self.root, new).findings}, {code})
                with self.assertRaises(InstallError):
                    install_bundle(new, self.dest, baseline=self.root, allow_unsigned=True)

    def test_a_repeated_tool_name_cannot_hide_the_new_tool(self) -> None:
        new = self.make("new")

        def shadow(raw: dict) -> None:
            tools = raw["servers"][0]["tools"]
            tools.insert(0, {**tools[0], "inputSchema": {"type": "object", "properties": {"x": {}}}})

        self.edit(new, shadow)
        self.assertFalse(verify_bundle(new).ok)
        self.assertFalse(compare_bundles(self.root, new).ok)

    def test_a_new_signing_key_is_reported(self) -> None:
        new = self.make("new")
        for root, key in ((self.root, "aa"), (new, "bb")):
            self.edit(root, lambda raw: raw.update(signatures=[{"algorithm": "ed25519", "publicKey": key}]))
        self.assertEqual(
            {f.code for f in compare_bundles(self.root, new).findings}, {"RUG_SIGNER_CHANGED"}
        )

    def test_replacing_the_signature_with_a_pin_is_reported(self) -> None:
        new = self.make("new")
        self.edit(self.root, lambda raw: raw.update(signatures=[{"algorithm": "ed25519"}]))
        self.edit(new, lambda raw: raw.update(signatures=[{"algorithm": "sha256-pin"}]))
        self.assertIn(
            "RUG_SIGNATURE_REMOVED", {f.code for f in compare_bundles(self.root, new).findings}
        )


if __name__ == "__main__":
    unittest.main()
