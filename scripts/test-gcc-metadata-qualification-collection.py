"""Regression tests for the controller collector, using only synthetic evidence."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
REPORT = "qualification.json"
DECLARATION = REPORT + ".orchestration-declaration.json"


class CollectionTest(unittest.TestCase):
    def setUp(self):
        parent = ROOT / "build" / "task-tmp"
        parent.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source = root / "report"
        self.evidence = root / "evidence"
        self.source.mkdir()
        self.evidence.mkdir()
        self.declaration = b'{"synthetic":true}'

    def write_report(self, **identity_overrides):
        identity = {
            "path": str(self.source / DECLARATION),
            "bytes": len(self.declaration),
            "sha256": hashlib.sha256(self.declaration).hexdigest(),
        }
        identity.update(identity_overrides)
        (self.source / REPORT).write_text(json.dumps({
            "schemaVersion": 2,
            "provider": "gcc-metadata-reference-owner-qualification-v2",
            "orchestrationDeclaration": identity,
        }))

    def collect(self, outcome="success"):
        return subprocess.run([
            sys.executable, str(ROOT / "scripts" / "collect-gcc-metadata-qualification.py"),
            str(self.source), str(self.evidence), outcome,
        ], capture_output=True, text=True, check=False)

    def test_exact_completed_report(self):
        self.write_report()
        (self.source / DECLARATION).write_bytes(self.declaration)
        result = self.collect()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.evidence / DECLARATION).read_bytes(), self.declaration)
        self.assertEqual((self.evidence / REPORT).read_bytes(), (self.source / REPORT).read_bytes())

    def test_missing_declaration_retains_report_but_fails(self):
        self.write_report()
        # A published report must bind the declaration even if capture later failed.
        self.assertNotEqual(self.collect("failure").returncode, 0)
        self.assertTrue((self.evidence / REPORT).is_file())

    def test_changed_digest_retains_both_files_but_fails(self):
        self.write_report()
        changed = self.declaration.replace(b"true", b"null")
        (self.source / DECLARATION).write_bytes(changed)
        self.assertNotEqual(self.collect().returncode, 0)
        self.assertEqual((self.evidence / DECLARATION).read_bytes(), changed)
        self.assertTrue((self.evidence / REPORT).is_file())

    def test_wrong_byte_count_fails(self):
        self.write_report(bytes=len(self.declaration) + 1)
        (self.source / DECLARATION).write_bytes(self.declaration)
        self.assertNotEqual(self.collect().returncode, 0)

    def test_indirect_declaration_refuses_copy(self):
        self.write_report()
        (self.source / "ordinary.json").write_bytes(self.declaration)
        (self.source / DECLARATION).symlink_to("ordinary.json")
        self.assertNotEqual(self.collect().returncode, 0)
        self.assertFalse((self.evidence / DECLARATION).exists())
        self.assertTrue((self.evidence / REPORT).is_file())

    def test_partial_capture_retains_declaration(self):
        (self.source / DECLARATION).write_bytes(self.declaration)
        result = self.collect("failure")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.evidence / DECLARATION).read_bytes(), self.declaration)

    def test_successful_capture_cannot_omit_report(self):
        (self.source / DECLARATION).write_bytes(self.declaration)
        self.assertNotEqual(self.collect().returncode, 0)
        self.assertEqual((self.evidence / DECLARATION).read_bytes(), self.declaration)


if __name__ == "__main__":
    unittest.main()
