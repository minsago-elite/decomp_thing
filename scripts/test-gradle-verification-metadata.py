#!/usr/bin/env python3
"""Controls for scripts/gradle-verification-metadata.py (#2044)."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/gradle-verification-metadata.py"
NS = "https://schema.gradle.org/dependency-verification"
KEY = "A" * 24 + "0123456789ABCDEF"
OTHER_KEY = "B" * 40


def sha(data):
    return hashlib.sha256(data).hexdigest()


JAR = b"jar bytes"
POM = b"<project/>"
MODULE = json.dumps({"variants": [{"files": [{"name": "lib-jvm-1.0.jar", "url": "lib-1.0.jar"}]}]}).encode()
OLD_POM = b"<project>old</project>"


def metadata(trusted, components, settings=None):
    settings = settings or (
        "<verify-metadata>true</verify-metadata><verify-signatures>true</verify-signatures>"
        "<keyring-format>armored</keyring-format><key-servers enabled=\"false\"/>")
    return (f'<?xml version="1.0" encoding="UTF-8"?><verification-metadata xmlns="{NS}">'
            f"<configuration>{settings}<trusted-keys>{trusted}</trusted-keys></configuration>"
            f"<components>{components}</components></verification-metadata>")


def component(group, name, version, files):
    artifacts = "".join(f'<artifact name="{f}"><sha256 value="{sha(d)}"/></artifact>' for f, d in files)
    return f'<component group="{group}" name="{name}" version="{version}">{artifacts}</component>'


COMPONENTS = (component("org.example", "lib", "1.0", [("lib-1.0.module", MODULE), ("lib-jvm-1.0.jar", JAR)])
              + component("org.example", "lib", "0.9", [("lib-0.9.pom", OLD_POM)])
              + component("org.other", "tool", "2.0", [("tool-2.0.pom", POM)]))


class Tool(unittest.TestCase):
    def setUp(self):
        (ROOT / "build").mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix="gradle-verification-tool-", dir=ROOT / "build")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.keyring = self.root / "keys"
        self.keyring.write_text(f"pub    {KEY[-16:]}\nuid    Example\n", encoding="utf-8")
        self.supplement = self.root / "supplement.tsv"
        self.supplement.write_text("# none\n", encoding="utf-8")

    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-I", "-B", str(TOOL), *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def finalized(self):
        path = self.write("metadata.xml", metadata(
            f'<trusted-key id="{KEY}" group="^org[.]example($|([.].*))" regex="true"/>', COMPONENTS))
        result = self.run_tool("finalize", path, self.supplement)
        self.assertEqual(0, result.returncode, result.stderr)
        return path

    def test_finalize_scopes_regex_trust_to_exact_pinned_files(self):
        text = self.finalized().read_text()
        self.assertNotIn("regex", text)
        for file in ("lib-1.0.module", "lib-jvm-1.0.jar", "lib-0.9.pom"):
            self.assertIn(f'file="{file}"', text)
        self.assertNotIn('file="tool-2.0.pom"', text)
        self.assertIn('<key-servers enabled="false"/>', text)

    def test_finalize_merges_supplement_and_rejects_a_conflict(self):
        extra = b"evicted"
        self.supplement.write_text(f"org.example:bom:1.0\tbom-1.0.pom\t{sha(extra)}\tevidence\n")
        self.assertIn(sha(extra), self.finalized().read_text())
        path = self.write("conflict.xml", metadata("", COMPONENTS.replace(
            "</components>", "") + component("org.example", "bom", "1.0", [("bom-1.0.pom", b"other")])))
        result = self.run_tool("finalize", path, self.supplement)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("differs", result.stderr)

    def test_check_accepts_matching_pins_and_reports_each_difference(self):
        committed = self.finalized()
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        self.assertEqual(0, self.run_tool("check", committed, regenerated, self.supplement, self.keyring).returncode)
        changed = COMPONENTS.replace(sha(POM), sha(b"changed")) + component("org.new", "dep", "1.0", [("dep-1.0.jar", b"n")])
        changed = changed.replace(component("org.example", "lib", "0.9", [("lib-0.9.pom", OLD_POM)]), "")
        result = self.run_tool("check", committed, self.write("changed.xml", metadata("", changed)),
                               self.supplement, self.keyring)
        self.assertNotEqual(0, result.returncode)
        for marker in ("+ org.new:dep:1.0", "- org.example:lib:0.9", "! org.other:tool:2.0"):
            self.assertIn(marker, result.stderr)

    def test_check_rejects_trust_that_is_not_exact(self):
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        rules = {
            "regex": f'<trusted-key id="{KEY}" group="^org[.]example.*" regex="true"/>',
            "coordinate-only": f'<trusted-key id="{KEY}" group="org.other" name="tool" version="2.0"/>',
            "unpinned-file": f'<trusted-key id="{KEY}" group="org.other" name="tool" version="2.0" file="tool-2.0-sources.jar"/>',
            "missing-key": f'<trusted-key id="{OTHER_KEY}" group="org.other" name="tool" version="2.0" file="tool-2.0.pom"/>',
        }
        for label, rule in rules.items():
            committed = self.write(f"{label}.xml", metadata(rule, COMPONENTS))
            result = self.run_tool("check", committed, regenerated, self.supplement, self.keyring)
            self.assertNotEqual(0, result.returncode, label)
        servers = self.write("servers.xml", metadata("", COMPONENTS, settings=(
            "<verify-metadata>true</verify-metadata><verify-signatures>true</verify-signatures>"
            "<keyring-format>armored</keyring-format>")))
        self.assertNotEqual(0, self.run_tool("check", servers, regenerated, self.supplement, self.keyring).returncode)
        trust = self.write("trust.xml", metadata("", COMPONENTS).replace(
            "<trusted-keys>", '<trusted-artifacts><trust group="org.other"/></trusted-artifacts><trusted-keys>'))
        self.assertNotEqual(0, self.run_tool("check", trust, regenerated, self.supplement, self.keyring).returncode)

    def cache(self, extra=()):
        files = self.root / "files-2.1"
        entries = [("org.example", "lib", "1.0", "lib-1.0.module", MODULE),
                   ("org.example", "lib", "1.0", "lib-jvm-1.0.jar", JAR),
                   ("org.example", "lib", "1.0", "lib-1.0.jar.asc", b"signature"),
                   ("org.example", "lib", "0.9", "lib-0.9.pom", OLD_POM),
                   ("org.other", "tool", "2.0", "tool-2.0.pom", POM), *extra]
        for group, name, version, file, data in entries:
            path = files / group / name / version / hashlib.sha1(data).hexdigest() / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return files

    def test_repository_uses_module_urls_version_listings_and_validates(self):
        committed = self.finalized()
        repository = self.root / "repository"
        result = self.run_tool("build-repository", committed, self.cache([
            ("org.other", "tool", "2.0", "tool-2.0.jar", b"unpinned"),
            ("org.other", "tool", "2.0", "tool-2.0.pom", b"tampered duplicate")]), repository)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(JAR, (repository / "org/example/lib/1.0/lib-1.0.jar").read_bytes())
        self.assertTrue((repository / "org/example/lib/1.0/lib-1.0.jar.asc").is_file())
        self.assertFalse((repository / "org/other/tool/2.0/tool-2.0.jar").exists())
        listing = (repository / "org/example/lib/maven-metadata.xml").read_text()
        self.assertIn("<version>0.9</version><version>1.0</version>", listing)
        self.assertEqual(0, self.run_tool("validate-repository", committed, repository).returncode)

        def tampered(mutate):
            copy = self.root / f"copy-{len(list(self.root.glob('copy-*')))}"
            subprocess.run(["cp", "-a", str(repository), str(copy)], check=True)
            mutate(copy)
            return self.run_tool("validate-repository", committed, copy)

        cases = {
            "pom": lambda r: (r / "org/other/tool/2.0/tool-2.0.pom").write_bytes(b"<project>evil</project>"),
            "listing": lambda r: (r / "org/example/lib/maven-metadata.xml").write_text(listing.replace("<version>1.0</version>", "")),
            "extra version": lambda r: (r / "org/example/lib/0.8").mkdir() or (r / "org/example/lib/0.8/lib-0.8.pom").write_bytes(b"x"),
            "metadata index": lambda r: (r / "modules-2/metadata-2.107").mkdir(parents=True) or (r / "modules-2/metadata-2.107/descriptors.bin").write_bytes(b"x"),
            "missing": lambda r: (r / "org/example/lib/1.0/lib-1.0.jar").unlink(),
            "manifest": lambda r: (r / "verified-repository.sha256").write_text(""),
        }
        for label, mutate in cases.items():
            self.assertNotEqual(0, tampered(mutate).returncode, label)

    def test_repository_requires_every_pinned_file(self):
        committed = self.finalized()
        files = self.cache()
        for path in files.rglob("tool-2.0.pom"):
            path.write_bytes(b"tampered")
        result = self.run_tool("build-repository", committed, files, self.root / "repository")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("missing or altered", result.stderr)


if __name__ == "__main__":
    unittest.main()
