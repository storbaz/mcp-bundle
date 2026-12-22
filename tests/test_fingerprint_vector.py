import json, hashlib, unittest
from pathlib import Path

from mcp_bundle.manifest import canonical_bytes, sha256_bytes


class FingerprintVectorTest(unittest.TestCase):
    def test_manifest_fingerprint_vector(self):
        vector = json.loads(Path('docs/fingerprint-test-vector.json').read_text(encoding='utf-8-sig'))
        m = vector['manifestFingerprint']
        raw = m['inputManifest']
        canonical = canonical_bytes(raw)
        self.assertEqual(canonical.decode('utf-8'), m['canonicalWithoutSignatures'])
        self.assertEqual(sha256_bytes(canonical), m['sha256'])
        # source key order / extra signature content must not affect fingerprint
        reordered = {
            'skills': raw['skills'],
            'format': raw['format'],
            'signatures': [{'algorithm': 'ed25519', 'publicKey': '00', 'signature': '11'}],
            'name': raw['name'],
            'version': raw['version'],
        }
        self.assertEqual(sha256_bytes(canonical_bytes(reordered)), m['sha256'])

    def test_artifact_line_endings_vector(self):
        vector = json.loads(Path('docs/fingerprint-test-vector.json').read_text(encoding='utf-8-sig'))
        a = vector['artifactDigest']
        lf = b"---\nname: hello\n---\n\n# Hello\n"
        crlf = lf.replace(b"\n", b"\r\n")
        self.assertEqual(hashlib.sha256(lf).hexdigest(), a['lfBytesSha256'])
        self.assertEqual(hashlib.sha256(crlf).hexdigest(), a['crlfBytesSha256'])
        self.assertNotEqual(a['lfBytesSha256'], a['crlfBytesSha256'])


if __name__ == '__main__':
    unittest.main()
