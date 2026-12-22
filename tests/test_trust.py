import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

from mcp_bundle.cli import cmd_init
from mcp_bundle.trust import TrustStore, TrustError
from mcp_bundle.verify import verify_bundle


class TrustStoreTests(unittest.TestCase):
    def test_pin_and_tofu(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        store = TrustStore.load(tmp / "trust.json")
        with self.assertRaises(TrustError):
            store.pin(key_id="k1", public_key="aa" * 32)  # no tofu
        key = store.pin(key_id="k1", public_key="aa" * 32, publisher="demo", tofu=True)
        self.assertEqual(key.status, "active")
        self.assertEqual(key.publisher, "demo")
        # same key is idempotent
        key2 = store.pin(key_id="k1", public_key="aa" * 32, tofu=True)
        self.assertEqual(key2.public_key, "aa" * 32)
        # different key for same id is refused
        with self.assertRaises(TrustError):
            store.pin(key_id="k1", public_key="bb" * 32, tofu=True)

    def test_revoke_blocks_check(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        store = TrustStore.load(tmp / "trust.json")
        store.pin(key_id="k1", public_key="aa" * 32, tofu=True)
        store.revoke("k1", note="compromised")
        ok, msg = store.check_ed25519(key_id="k1", public_key="aa" * 32)
        self.assertFalse(ok)
        self.assertIn("revoked", msg)

    def test_rotate(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        store = TrustStore.load(tmp / "trust.json")
        store.pin(key_id="old", public_key="11" * 32, tofu=True)
        new = store.rotate(old_key_id="old", new_key_id="new", new_public_key="22" * 32)
        self.assertEqual(new.rotated_from, "old")
        self.assertEqual(store.get("old").status, "revoked")
        self.assertEqual(store.get("new").status, "active")

    def test_save_and_reload(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        path = tmp / "trust.json"
        store = TrustStore.load(path)
        store.pin(key_id="k1", public_key="aa" * 32, publisher="demo", tofu=True)
        store.save()
        loaded = TrustStore.load(path)
        self.assertIn("k1", loaded.keys)
        self.assertEqual(loaded.keys["k1"].publisher, "demo")

    def test_check_tofu_pins(self) -> None:
        tmp = Path(tempfile.mkdtemp())
        store = TrustStore.load(tmp / "trust.json")
        ok, msg = store.check_ed25519(key_id="k1", public_key="aa" * 32, tofu=False)
        self.assertFalse(ok)
        self.assertIn("not pinned", msg)
        ok, msg = store.check_ed25519(key_id="k1", public_key="aa" * 32, tofu=True, publisher="demo")
        self.assertTrue(ok)
        self.assertIn("pinned", msg.lower())
        ok, msg = store.check_ed25519(key_id="k1", public_key="bb" * 32, tofu=True)
        self.assertFalse(ok)
        self.assertIn("does not match", msg)


class VerifyTrustIntegrationTests(unittest.TestCase):
    def test_require_trust_without_store_fails(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "bundle"
        cmd_init(Namespace(path=str(root), name="@test/bundle", force=False))
        # unsigned bundle + require_trust => fail closed
        report = verify_bundle(root, require_trust=True)
        codes = {f.code for f in report.findings}
        self.assertTrue(codes & {"TRUST_REQUIRED", "TRUST_STORE_MISSING"})
        self.assertFalse(report.ok)

    def test_trust_store_invalid(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "bundle"
        cmd_init(Namespace(path=str(root), name="@test/bundle", force=False))
        bad = Path(tmp.name) / "trust.json"
        bad.write_text("{not json", encoding="utf-8")
        report = verify_bundle(root, trust_store=bad)
        codes = {f.code for f in report.findings}
        self.assertIn("TRUST_STORE_INVALID", codes)


if __name__ == "__main__":
    unittest.main()
