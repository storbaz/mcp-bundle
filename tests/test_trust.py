import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

from mcp_bundle.cli import cmd_init
from mcp_bundle.installer import InstallError, install_bundle
from mcp_bundle.manifest import MANIFEST_FILE, canonical_bytes, load_raw, sha256_bytes
from mcp_bundle.trust import TrustStore, TrustError, key_fingerprint
from mcp_bundle.verify import verify_bundle

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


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


class PinSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = TrustStore.load(Path(tempfile.mkdtemp()) / "trust.json")
        self.public_key = "aa" * 32

    def test_only_a_matching_fingerprint_makes_a_pin_manual(self) -> None:
        with self.assertRaises(TrustError):
            self.store.pin(key_id="k1", public_key=self.public_key, tofu=True, fingerprint="00" * 32)
        self.assertIsNone(self.store.get("k1"))
        self.assertEqual(self.store.pin(key_id="k1", public_key=self.public_key, tofu=True).pin_source, "tofu")
        _, message = self.store.check_ed25519(key_id="k1", public_key=self.public_key)
        self.assertIn("NOT verified", message)
        self.store.pin(key_id="k1", public_key=self.public_key, fingerprint=key_fingerprint(self.public_key))
        self.assertEqual(self.store.get("k1").pin_source, "manual")

    def test_old_stores_do_not_gain_a_source(self) -> None:
        self.store.pin(key_id="k1", public_key=self.public_key, tofu=True)
        entry = self.store.get("k1").to_dict()
        del entry["pinSource"]
        old = TrustStore(self.store.path, {"format": self.store.format, "keys": [entry]})
        self.assertEqual(old.get("k1").pin_source, "unknown")
        # seeing the same key again checks nothing new
        ok, message = old.check_ed25519(key_id="k1", public_key=self.public_key, tofu=True)
        self.assertTrue(ok)
        self.assertIn("unknown", message)
        old.pin(key_id="k1", public_key=self.public_key, tofu=True)
        self.assertEqual(old.get("k1").pin_source, "unknown")
        old.pin(key_id="k1", public_key=self.public_key, fingerprint=key_fingerprint(self.public_key))
        self.assertEqual(old.get("k1").pin_source, "manual")


class RotationRevocationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = TrustStore.load(Path(tempfile.mkdtemp()) / "trust.json")
        self.old, self.new, self.third = "aa" * 32, "bb" * 32, "cc" * 32
        self.store.pin(key_id="old", public_key=self.old, fingerprint=key_fingerprint(self.old))

    def test_rotation_needs_the_old_key_pinned_in_this_store(self) -> None:
        other = TrustStore.load(Path(tempfile.mkdtemp()) / "trust.json")
        with self.assertRaises(TrustError):
            other.rotate(old_key_id="old", new_key_id="new", new_public_key=self.new)
        self.assertEqual(other.keys, {})

    def test_revoked_key_cannot_name_a_successor(self) -> None:
        self.store.revoke("old", note="compromised")
        with self.assertRaises(TrustError):
            self.store.rotate(old_key_id="old", new_key_id="new", new_public_key=self.new)
        self.assertIsNone(self.store.get("new"))

    def test_successor_does_not_inherit_manual(self) -> None:
        key = self.store.rotate(old_key_id="old", new_key_id="new", new_public_key=self.new)
        self.assertEqual(key.pin_source, "rotation")
        _, message = self.store.check_ed25519(key_id="new", public_key=self.new)
        self.assertIn("NOT verified", message)

    def test_revoking_a_predecessor_revokes_the_whole_chain(self) -> None:
        self.store.rotate(old_key_id="old", new_key_id="new", new_public_key=self.new)
        self.store.rotate(old_key_id="new", new_key_id="third", new_public_key=self.third)
        self.assertTrue(self.store.check_ed25519(key_id="third", public_key=self.third)[0])
        self.store.revoke("new", note="compromised")
        self.assertFalse(self.store.check_ed25519(key_id="third", public_key=self.third, tofu=True)[0])

    def test_early_predecessor_reaches_the_end_of_the_chain(self) -> None:
        self.store.rotate(old_key_id="old", new_key_id="new", new_public_key=self.new)
        self.store.rotate(old_key_id="new", new_key_id="third", new_public_key=self.third)
        self.store.revoke("old", note="compromised")
        self.assertFalse(self.store.check_ed25519(key_id="third", public_key=self.third, tofu=True)[0])

    def test_successor_checked_by_fingerprint_survives(self) -> None:
        self.store.rotate(old_key_id="old", new_key_id="new", new_public_key=self.new)
        self.store.pin(key_id="new", public_key=self.new, fingerprint=key_fingerprint(self.new))
        self.store.revoke("old", note="compromised")
        self.assertTrue(self.store.check_ed25519(key_id="new", public_key=self.new)[0])

    def test_revoked_key_cannot_return_under_another_id(self) -> None:
        self.store.pin(key_id="other", public_key=self.new, tofu=True)
        self.store.revoke("old", note="compromised")
        self.assertFalse(self.store.check_ed25519(key_id="again", public_key=self.old, tofu=True)[0])
        with self.assertRaises(TrustError):
            self.store.pin(key_id="again", public_key=self.old, fingerprint=key_fingerprint(self.old))
        with self.assertRaises(TrustError):
            self.store.rotate(old_key_id="other", new_key_id="again", new_public_key=self.old)
        self.assertIsNone(self.store.get("again"))


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography not installed")
class SignedBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "bundle"
        self.store_path = self.tmp / "trust.json"
        cmd_init(Namespace(path=str(self.root), name="@test/bundle", force=False))
        raw = load_raw(self.root)
        raw.pop("signatures", None)
        key = Ed25519PrivateKey.generate()
        raw["signatures"] = [
            {
                "algorithm": "ed25519",
                "keyId": "k1",
                "publicKey": key.public_key().public_bytes_raw().hex(),
                "signature": key.sign(sha256_bytes(canonical_bytes(raw)).encode()).hex(),
            }
        ]
        (self.root / MANIFEST_FILE).write_text(json.dumps(raw), encoding="utf-8")

    def install(self, name: str, **kwargs):
        return install_bundle(
            self.root, self.tmp / name, trust_store=self.store_path, require_trust=True, **kwargs
        )

    def test_lock_and_report_name_the_pin_source(self) -> None:
        lock = self.install("installed", trust_tofu=True)
        self.assertEqual([p["source"] for p in lock["trust"]["pins"]], ["tofu"])
        report = verify_bundle(self.root, trust_store=self.store_path, require_trust=True)
        self.assertTrue(report.ok)
        pinned = next(f for f in report.findings if f.code == "TRUST_KEY_PINNED")
        self.assertIn("tofu", pinned.message)

    def test_signed_before_revocation_installed_after_fails(self) -> None:
        self.install("before", trust_tofu=True)
        store = TrustStore.load(self.store_path)
        store.revoke("k1", note="compromised")
        store.save()
        self.assertNotIn("ED25519_INVALID", {f.code for f in verify_bundle(self.root).findings})
        with self.assertRaises(InstallError):
            self.install("after", trust_tofu=True)
        self.assertFalse((self.tmp / "after").exists())


if __name__ == "__main__":
    unittest.main()
