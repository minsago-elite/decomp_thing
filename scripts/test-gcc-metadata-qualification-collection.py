"""Regression tests for the controller collector, using only synthetic evidence."""

import hashlib
import json
import os
from pathlib import Path
import shutil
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


class OrchestrationTest(unittest.TestCase):
    def setUp(self):
        parent = ROOT / "build" / "task-tmp"
        parent.mkdir(parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.work = self.root / "build" / "gcc-metadata-reference"
        self.source = self.work / "private" / "report"
        self.evidence = self.work / "evidence"
        self.evidence.mkdir(parents=True)
        self.declaration = b'{"synthetic":true}'
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.script = scripts / "ci-qualify-gcc-metadata-reference.sh"
        original = (ROOT / "scripts" / self.script.name).read_text()
        # Test only collection/cleanup orchestration; the real root-owned extension
        # ownership predicate is covered separately. No host privilege or mount changes.
        start = original.index("require_extension_owner() {")
        end = original.index("\n}\n", start) + 3
        original = original[:start] + "require_extension_owner() { :; }" + original[end:]
        original = original.replace(
            'installation="/var/lib/decomp-ci-application-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT/bundle"',
            'installation="$project_root/synthetic-installation"')
        self.script.write_text(original)
        shutil.copy(ROOT / "scripts" / "collect-gcc-metadata-qualification.py", scripts)
        self.marker = self.root / "cleanup-requested"
        stub = self.root / "stub.bash"
        stub.write_text("""
mountpoint() { return 1; }
sudo() {
  [[ "$1" == -n ]] || return 99
  shift
  case "$1" in
    test) "$@" ;;
    rm) printf 'synthetic cleanup request\n' > "$TEST_CLEANUP_MARKER" ;;
    *) return 99 ;;
  esac
}
""")
        self.env = {
            "PATH": os.environ["PATH"], "HOME": str(self.root),
            "BASH_ENV": str(stub), "GITHUB_ACTIONS": "true",
            "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1",
            "TEST_CLEANUP_MARKER": str(self.marker),
        }

    def write_report(self):
        self.source.mkdir(parents=True, mode=0o700)
        self.source.parent.chmod(0o700)
        (self.source / REPORT).write_text(json.dumps({
            "schemaVersion": 2,
            "provider": "gcc-metadata-reference-owner-qualification-v2",
            "orchestrationDeclaration": {
                "path": str(self.source / DECLARATION),
                "bytes": len(self.declaration),
                "sha256": hashlib.sha256(self.declaration).hexdigest(),
            },
        }))

    def run_mode(self, mode):
        return subprocess.run(["bash", str(self.script), mode], env=self.env,
                              capture_output=True, text=True, check=False)

    def assert_cleanup_refused(self):
        result = self.run_mode("cleanup")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.marker.exists())

    def test_cleanup_refuses_missing_declaration(self):
        self.write_report()
        self.assert_cleanup_refused()

    def test_cleanup_refuses_changed_declaration(self):
        self.write_report()
        (self.source / DECLARATION).write_bytes(self.declaration.replace(b"true", b"null"))
        self.assert_cleanup_refused()

    def test_cleanup_refuses_indirect_declaration(self):
        self.write_report()
        (self.source / "ordinary.json").write_bytes(self.declaration)
        (self.source / DECLARATION).symlink_to("ordinary.json")
        self.assert_cleanup_refused()

    def test_cleanup_accepts_exact_declaration_without_writing_evidence(self):
        self.write_report()
        (self.source / DECLARATION).write_bytes(self.declaration)
        result = self.run_mode("cleanup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.marker.exists())
        self.assertEqual(list(self.evidence.iterdir()), [])

    def test_collection_refuses_indirect_evidence_without_hashing_it(self):
        (self.root / "ordinary.json").write_bytes(self.declaration)
        (self.evidence / "linked.json").symlink_to(self.root / "ordinary.json")
        # Keep a regular artifact too, so a failed collection still yields its digest.
        (self.evidence / "regular.json").write_bytes(b"{}")
        result = self.run_mode("collect")
        manifest = (self.evidence / "artifact-sha256.txt").read_text()
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("linked.json", manifest)
        self.assertIn("regular.json", manifest)
        errors = (self.evidence / "collection-errors.log").read_bytes()
        self.assertIn(b"linked.json", errors)
        self.assertIn(f"{hashlib.sha256(errors).hexdigest()}  collection-errors.log", manifest)


if __name__ == "__main__":
    unittest.main()
