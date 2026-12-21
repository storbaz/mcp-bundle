"""Conformance-oriented tests for the Agent Skills / SEP-2640 reference layer."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from mcp_bundle.skills import (
    build_skill_entry,
    parse_frontmatter,
    validate_frontmatter,
    validate_skill_name,
    verify_skill_directory,
)


def write_skill(root: Path, name: str = "hello-skill", body: str = "# Hi\n", *, extra: str = "") -> Path:
    skill_dir = root / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: A test skill.{extra}\n---\n{body}",
        encoding="utf-8",
    )
    return skill_dir


class SkillConformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_minimal_skill_passes(self) -> None:
        skill_dir = write_skill(self.root)
        report = verify_skill_directory(skill_dir)
        self.assertTrue(report.ok, report.as_dict())
        self.assertEqual(report.warnings, [])

    def test_frontmatter_parses_metadata_map(self) -> None:
        fm, body = parse_frontmatter(
            "---\nname: demo\ndescription: Demo.\nmetadata:\n  author: acme\n  version: \"1.0\"\n---\nBody\n"
        )
        self.assertEqual(fm["name"], "demo")
        self.assertEqual(fm["metadata"], {"author": "acme", "version": "1.0"})
        self.assertEqual(body.strip(), "Body")

    def test_name_rules(self) -> None:
        self.assertEqual(validate_skill_name("pdf-processing"), [])
        self.assertEqual(validate_skill_name("data2"), [])
        self.assertTrue(validate_skill_name("PDF-Processing"))
        self.assertTrue(validate_skill_name("-pdf"))
        self.assertTrue(validate_skill_name("pdf-"))
        self.assertTrue(validate_skill_name("pdf--processing"))
        self.assertTrue(validate_skill_name("pdf processing"))
        mismatch = validate_skill_name("hello", dir_name="other")
        self.assertTrue(any(f.code == "SKILL_NAME_MISMATCH" for f in mismatch))

    def test_frontmatter_requires_name_and_description(self) -> None:
        report = validate_frontmatter({"name": "ok"})
        self.assertFalse(report.ok)
        self.assertTrue(any(f.code == "SKILL_DESCRIPTION_INVALID" for f in report.findings))

    def test_dir_name_must_match_frontmatter_name(self) -> None:
        skill_dir = self.root / "actual-dir"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text(
            "---\nname: different\ndescription: x\n---\n# x\n", encoding="utf-8"
        )
        report = verify_skill_directory(skill_dir)
        self.assertFalse(report.ok)
        self.assertTrue(any(f.code == "SKILL_NAME_MISMATCH" for f in report.findings))

    def test_build_entry_shape_and_digests(self) -> None:
        skill_dir = write_skill(self.root, name="refunds")
        (skill_dir / "examples").mkdir()
        (skill_dir / "examples" / "email.md").write_text("hello\n", encoding="utf-8")
        entry = build_skill_entry(skill_dir, skill_path="acme/billing/refunds")

        self.assertEqual(entry["uri"], "skill://acme/billing/refunds/SKILL.md")
        self.assertEqual(entry["frontmatter"]["name"], "refunds")
        resources = {r["uri"]: r for r in entry["resources"]}
        self.assertIn("skill://acme/billing/refunds/SKILL.md", resources)
        self.assertIn("skill://acme/billing/refunds/examples/email.md", resources)
        for r in entry["resources"]:
            self.assertRegex(r["digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertIsInstance(r["size"], int)
            self.assertGreater(r["size"], 0)

        # digest matches actual bytes
        raw = (skill_dir / "SKILL.md").read_bytes()
        import hashlib
        self.assertEqual(resources[entry["uri"]]["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertEqual(resources[entry["uri"]]["size"], len(raw))

    def test_skill_path_final_segment_must_match_name(self) -> None:
        skill_dir = write_skill(self.root, name="refunds")
        with self.assertRaises(ValueError):
            build_skill_entry(skill_dir, skill_path="acme/billing/wrong")

    def test_nested_file_is_listed_as_resource(self) -> None:
        skill_dir = write_skill(self.root, name="demo")
        nested = skill_dir / "references"
        nested.mkdir()
        (nested / "REF.md").write_text("ref\n", encoding="utf-8")
        report = verify_skill_directory(skill_dir)
        self.assertTrue(report.ok, report.as_dict())
        entry = build_skill_entry(skill_dir)
        uris = [r["uri"] for r in entry["resources"]]
        self.assertIn("skill://demo/references/REF.md", uris)

    def test_missing_skill_md_fails(self) -> None:
        empty = self.root / "empty"
        empty.mkdir()
        report = verify_skill_directory(empty)
        self.assertFalse(report.ok)
        self.assertTrue(any(f.code == "SKILL_MISSING" for f in report.findings))

    def test_invalid_frontmatter_fails(self) -> None:
        skill_dir = self.root / "broken"
        skill_dir.mkdir()
        (skill_dir / "SKILL.md").write_text("no frontmatter\n", encoding="utf-8")
        report = verify_skill_directory(skill_dir)
        self.assertFalse(report.ok)
        self.assertTrue(any(f.code == "SKILL_FRONTMATTER_INVALID" for f in report.findings))


if __name__ == "__main__":
    unittest.main()
