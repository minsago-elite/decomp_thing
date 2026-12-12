#!/usr/bin/env python3
"""Controls for scripts/gradle-verification-metadata.py (#2044)."""
import hashlib
import importlib.util
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/gradle-verification-metadata.py"
NS = "https://schema.gradle.org/dependency-verification"
FIXTURE = ROOT / "scripts/fixtures/gradle-verification"
KEY = "6F538074CCEBF35F28AF9B066A0975F8B1127B83"
OTHER_KEY = "B" * 40


def sha(data):
    return hashlib.sha256(data).hexdigest()


JAR = (FIXTURE / "kotlin-tooling-core-2.4.0.pom").read_bytes()
POM = (FIXTURE / "kotlin-script-runtime-2.4.21.pom").read_bytes()
MODULE = json.dumps({"variants": [{"files": [{"name": "lib-jvm-1.0.jar", "url": "lib-1.0.jar"}]}]}).encode()
OLD_POM = (FIXTURE / "kotlin-tooling-core-2.4.21.pom").read_bytes()
EVICTED = (FIXTURE / "kotlin-script-runtime-2.4.0.pom").read_bytes()
SIGNATURE = (FIXTURE / "kotlin-tooling-core-2.4.0.pom.asc").read_bytes()
OLD_SIGNATURE = (FIXTURE / "kotlin-tooling-core-2.4.21.pom.asc").read_bytes()
EVICTED_SIGNATURE = (FIXTURE / "kotlin-script-runtime-2.4.0.pom.asc").read_bytes()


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
        self.keyring = self.root / "verification-keyring.keys"
        shutil.copyfile(ROOT / "gradle/verification-keyring.keys", self.keyring)
        self.unsigned = self.root / "verification-unsigned.tsv"
        self.unsigned.write_text(f"org.example:lib:1.0\tlib-1.0.module\t{sha(MODULE)}\tfixture\n"
                                 f"org.other:tool:2.0\ttool-2.0.pom\t{sha(POM)}\tfixture\n")
        self.supplement = self.root / "supplement.tsv"
        self.supplement.write_text("# none\n", encoding="utf-8")
        self.signatures = self.root / "signatures.tsv"

    def run_tool(self, *args):
        if args[0] == "finalize":
            args = (*args, self.root / "metadata.xml")
        return subprocess.run([sys.executable, "-I", "-B", str(TOOL), *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def finalized(self):
        path = self.write("metadata.xml", metadata(
            f'<trusted-key id="{KEY}" group="^org[.]example($|([.].*))" regex="true"/>', COMPONENTS))
        result = self.run_tool("finalize", path, self.supplement, self.cache(), self.signatures)
        self.assertEqual(0, result.returncode, result.stderr)
        return path

    def test_finalize_scopes_regex_trust_to_exact_signed_pinned_files(self):
        text = self.finalized().read_text()
        self.assertNotIn("regex", text)
        for file in ("lib-jvm-1.0.jar", "lib-0.9.pom"):
            self.assertIn(f'file="{file}"', text)
        # No detached signature in the cache: no trust, and no signature pin.
        self.assertNotIn('file="lib-1.0.module"', text)
        self.assertNotIn('file="tool-2.0.pom"', text)
        self.assertIn('<key-servers enabled="false"/>', text)
        listed = self.signatures.read_text()
        self.assertIn(f"org.example:lib:1.0\tlib-jvm-1.0.jar\t{sha(SIGNATURE)}", listed)
        self.assertIn(f"org.example:lib:0.9\tlib-0.9.pom\t{sha(OLD_SIGNATURE)}", listed)
        self.assertNotIn("lib-1.0.module", listed)

    def test_finalize_merges_supplement_with_its_signer_and_rejects_a_conflict(self):
        self.supplement.write_text(
            f"org.other:bom:1.0\tbom-1.0.pom\t{sha(EVICTED)}\t{KEY}\tevidence\n"
            f"org.other:parent:1\tparent-1.pom\t{sha(b'parent')}\t-\tunsigned evidence\n")
        with self.unsigned.open("a") as stream:
            stream.write(f"org.other:parent:1\tparent-1.pom\t{sha(b'parent')}\tfixture\n")
        text = self.finalized().read_text()
        self.assertIn(sha(EVICTED), text)
        self.assertIn('name="bom" version="1.0" file="bom-1.0.pom"', text)
        self.assertNotIn('file="parent-1.pom"', text)
        self.assertIn(f"org.other:bom:1.0\tbom-1.0.pom\t{sha(EVICTED_SIGNATURE)}", self.signatures.read_text())
        same = self.write("same.xml", metadata("", COMPONENTS + component(
            "org.other", "bom", "1.0", [("bom-1.0.pom", EVICTED)])))
        result = self.run_tool("finalize", same, self.supplement, self.cache(), self.signatures)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('origin="Independently verified" reason="evidence"', same.read_text())
        path = self.write("conflict.xml", metadata("", COMPONENTS + component(
            "org.other", "bom", "1.0", [("bom-1.0.pom", b"other")])))
        result = self.run_tool("finalize", path, self.supplement, self.cache(), self.signatures)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("differs", result.stderr)

    def test_check_accepts_matching_pins_and_reports_each_difference(self):
        committed = self.finalized()
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        self.assertEqual(0, self.run_tool("check", committed, regenerated, self.supplement, self.signatures, self.keyring).returncode)
        changed = COMPONENTS.replace(sha(POM), sha(b"changed")) + component("org.new", "dep", "1.0", [("dep-1.0.jar", b"n")])
        changed = changed.replace(component("org.example", "lib", "0.9", [("lib-0.9.pom", OLD_POM)]), "")
        result = self.run_tool("check", committed, self.write("changed.xml", metadata("", changed)),
                               self.supplement, self.signatures, self.keyring)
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
            self.signatures.write_text(f"org.other:tool:2.0\ttool-2.0.pom\t{sha(b'x')}\n"
                                       f"org.other:tool:2.0\ttool-2.0-sources.jar\t{sha(b'x')}\n")
            result = self.run_tool("check", committed, regenerated, self.supplement, self.signatures, self.keyring)
            self.assertNotEqual(0, result.returncode, label)
        self.signatures.write_text("")
        servers = self.write("servers.xml", metadata("", COMPONENTS, settings=(
            "<verify-metadata>true</verify-metadata><verify-signatures>true</verify-signatures>"
            "<keyring-format>armored</keyring-format>")))
        self.assertNotEqual(0, self.run_tool("check", servers, regenerated, self.supplement, self.signatures, self.keyring).returncode)
        trust = self.write("trust.xml", metadata("", COMPONENTS).replace(
            "<trusted-keys>", '<trusted-artifacts><trust group="org.other"/></trusted-artifacts><trusted-keys>'))
        self.assertNotEqual(0, self.run_tool("check", trust, regenerated, self.supplement, self.signatures, self.keyring).returncode)

    def test_artifact_level_pgp_becomes_exact_trust_with_a_pinned_signature(self):
        self.unsigned.write_text(f"org.example:lib:1.0\tlib-1.0.module\t{sha(MODULE)}\tfixture\n"
                                 f"org.example:lib:1.0\tlib-jvm-1.0.jar\t{sha(JAR)}\tfixture\n"
                                 f"org.example:lib:0.9\tlib-0.9.pom\t{sha(OLD_POM)}\tfixture\n")
        tool_signature = (FIXTURE / "kotlin-script-runtime-2.4.21.pom.asc").read_bytes()
        generated = COMPONENTS.replace(f'<sha256 value="{sha(POM)}"/>',
                                       f'<pgp value="{KEY}"/><sha256 value="{sha(POM)}"/>')
        path = self.write("pgp.xml", metadata("", generated))
        files = self.cache([("org.other", "tool", "2.0", "tool-2.0.pom.asc", tool_signature)])
        result = self.run_tool("finalize", path, self.supplement, files, self.signatures)
        self.assertEqual(0, result.returncode, result.stderr)
        text = path.read_text()
        self.assertNotIn("<pgp", text)
        self.assertIn(f'<trusted-key id="{KEY}" group="org.other" name="tool" version="2.0" file="tool-2.0.pom"/>', text)
        self.assertIn(f"org.other:tool:2.0\ttool-2.0.pom\t{sha(tool_signature)}", self.signatures.read_text())
        repository = self.root / "pgp-repository"
        self.assertEqual(0, self.run_tool("build-repository", path, self.signatures, files, repository).returncode)
        self.assertEqual(0, self.run_tool("validate-repository", path, self.signatures, repository).returncode)
        dropped = self.tampered(path, repository, lambda r: (r / "org/other/tool/2.0/tool-2.0.pom.asc").unlink())
        self.assertNotEqual(0, dropped.returncode)
        # A committed file may not keep the artifact-level entry.
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        leftover = self.write("leftover.xml", text.replace(f'<sha256 value="{sha(POM)}"', f'<pgp value="{KEY}"/><sha256 value="{sha(POM)}"', 1))
        result = self.run_tool("check", leftover, regenerated, self.supplement, self.signatures, self.keyring)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("unsupported element <pgp>", result.stderr)

    def test_settings_must_be_single_literal_text(self):
        committed = self.finalized()
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        tool = (self.supplement, self.signatures, self.keyring)
        text = committed.read_text()
        literal = "<verify-signatures>true</verify-signatures>"
        self.assertEqual(1, text.count(literal))
        variants = {
            "CDATA split": "<verify-signatures>tr<![CDATA[ue]]></verify-signatures>",
            "whole CDATA": "<verify-signatures><![CDATA[true]]></verify-signatures>",
            "character reference split": "<verify-signatures>tr&#117;e</verify-signatures>",
            "leading character reference": "<verify-signatures>&#116;rue</verify-signatures>",
            "entity split": "<verify-signatures>tru&#x65;</verify-signatures>",
            "padded": "<verify-signatures> true </verify-signatures>",
            "empty element": "<verify-signatures/>",
        }
        for label, replacement in variants.items():
            path = self.write(f"setting-{label.replace(' ', '-')}.xml", text.replace(literal, replacement))
            result = self.run_tool("check", path, regenerated, *tool)
            self.assertNotEqual(0, result.returncode, label)
        cdata = self.write("cdata.xml", text.replace("<components>", "<components><![CDATA[ ]]>", 1))
        self.assertNotEqual(0, self.run_tool("check", cdata, regenerated, *tool).returncode)
        self.assertEqual(0, self.run_tool("check", committed, regenerated, *tool).returncode)

    def test_finalize_refuses_a_generated_pgp_entry_without_its_signature(self):
        generated = COMPONENTS.replace(f'<sha256 value="{sha(POM)}"/>',
                                       f'<pgp value="{KEY}"/><sha256 value="{sha(POM)}"/>')
        path = self.write("pgp-unsigned.xml", metadata("", generated))
        before = path.read_text()
        result = self.run_tool("finalize", path, self.supplement, self.cache(), self.signatures)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("no detached signature", result.stderr)
        self.assertEqual(before, path.read_text())
        self.assertFalse(self.signatures.exists())

    def test_finalize_keeps_committed_signature_requirements(self):
        self.finalized()
        files = self.cache()
        for path in files.rglob("lib-0.9.pom.asc"):
            path.unlink()
        path = self.write("again.xml", metadata(
            f'<trusted-key id="{KEY}" group="^org[.]example($|([.].*))" regex="true"/>', COMPONENTS))
        result = self.run_tool("finalize", path, self.supplement, files, self.signatures)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("would be dropped", result.stderr)

    def test_update_retains_exact_reviewed_rules_omitted_by_offline_generation(self):
        original = self.finalized()
        annotated = COMPONENTS.replace(f'value="{sha(JAR)}"', f'value="{sha(JAR)}" '
                                       'origin="Generated by Gradle" reason="Artifact is not signed"')
        candidate = self.write("candidate.xml", metadata("", annotated))
        result = self.run_tool("finalize", candidate, self.supplement, self.cache(), self.signatures)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(original.read_text(), candidate.read_text().replace(' origin="Generated by Gradle"', ""))

    def test_update_checks_new_unsigned_exception_against_candidate_files(self):
        self.finalized()
        with self.unsigned.open("a") as out:
            out.write(f"org.other:parent:1\tparent-1.pom\t{sha(b'parent')}\tfixture\n")
        new = component("org.other", "parent", "1", [("parent-1.pom", b"parent")])
        candidate = self.write("candidate.xml", metadata("", COMPONENTS + new))
        result = self.run_tool("finalize", candidate, self.supplement, self.cache(), self.signatures)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_update_refuses_a_changed_detached_signature_for_an_existing_release(self):
        self.finalized()
        prior = self.signatures.read_text().replace(sha(SIGNATURE), sha(b"different publication"))
        self.signatures.write_text(prior)
        path = self.write("candidate.xml", metadata(
            f'<trusted-key id="{KEY}" group="org.example"/>', COMPONENTS))
        result = self.run_tool("finalize", path, self.supplement, self.cache(), self.signatures)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("published detached signature changed", result.stderr)
        self.assertEqual(prior, self.signatures.read_text())

    def test_check_validates_the_whole_document_as_gradle_reads_it(self):
        committed = self.finalized()
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        tool = (self.supplement, self.signatures, self.keyring)
        text = committed.read_text()
        alternate = '<artifact name="tool-2.0.pom"><sha256 value="' + "0" * 64 + '"/></artifact>'
        variants = {
            "prefixed component": text.replace("</components>", (
                f'<x:component xmlns:x="{NS}" group="org.other" name="tool" version="2.0">{alternate}'
                "</x:component></components>")),
            "other namespace": text.replace("</components>", (
                f'<component xmlns="urn:example:other" group="org.other" name="tool" version="2.0">{alternate}'
                "</component></components>")),
            "duplicate components": text.replace("</components>", (
                f'</components><components><component group="org.other" name="tool" version="2.0">{alternate}'
                "</component></components>")),
            "duplicate configuration": text.replace("<components>", (
                "<configuration><verify-metadata>false</verify-metadata></configuration><components>"), 1),
            "prefixed root": text.replace("<verification-metadata", '<v:verification-metadata xmlns:v="' + NS + '"', 1)
                                 .replace("</verification-metadata>", "</v:verification-metadata>"),
            "unknown attribute": text.replace('<component group="org.other"', '<component extra="x" group="org.other"', 1),
            "comment": text.replace("<components>", "<components><!-- note -->", 1),
            "text": text.replace("<components>", "<components>stray", 1),
        }
        for label, variant in variants.items():
            path = self.write(f"{label.replace(' ', '-')}.xml", variant)
            result = self.run_tool("check", path, regenerated, *tool)
            self.assertNotEqual(0, result.returncode, label)
        self.assertEqual(0, self.run_tool("check", committed, regenerated, *tool).returncode)

    def cache(self, extra=()):
        files = self.root / "files-2.1"
        entries = [("org.example", "lib", "1.0", "lib-1.0.module", MODULE),
                   ("org.example", "lib", "1.0", "lib-jvm-1.0.jar", JAR),
                   # Gradle stores a renamed file's signature under its URL.
                   ("org.example", "lib", "1.0", "lib-1.0.jar.asc", SIGNATURE),
                   ("org.example", "lib", "0.9", "lib-0.9.pom", OLD_POM),
                   ("org.example", "lib", "0.9", "lib-0.9.pom.asc", OLD_SIGNATURE),
                   ("org.other", "tool", "2.0", "tool-2.0.pom", POM),
                   ("org.other", "bom", "1.0", "bom-1.0.pom", EVICTED),
                   ("org.other", "bom", "1.0", "bom-1.0.pom.asc", EVICTED_SIGNATURE),
                   ("org.other", "parent", "1", "parent-1.pom", b"parent"), *extra]
        for group, name, version, file, data in entries:
            path = files / group / name / version / hashlib.sha1(data).hexdigest() / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return files

    def test_check_rejects_also_trust_and_unlisted_signatures(self):
        committed = self.finalized()
        regenerated = self.write("regenerated.xml", metadata("", COMPONENTS))
        tool = (self.supplement, self.signatures, self.keyring)
        self.assertEqual(0, self.run_tool("check", committed, regenerated, *tool).returncode)
        text = committed.read_text()
        also = self.write("also.xml", text.replace(f'<sha256 value="{sha(POM)}"/>', (
            f'<sha256 value="{sha(POM)}"><also-trust value="{"0" * 64}"/></sha256>')))
        result = self.run_tool("check", also, regenerated, *tool)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("unsupported", result.stderr)
        sibling = self.write("sibling.xml", text.replace(f'<sha256 value="{sha(POM)}"/>', (
            f'<sha256 value="{sha(POM)}"/><sha512 value="{"0" * 128}"/>')))
        self.assertNotEqual(0, self.run_tool("check", sibling, regenerated, *tool).returncode)
        listed = self.signatures.read_text()
        self.signatures.write_text("".join(l for l in listed.splitlines(True) if "lib-0.9.pom" not in l))
        result = self.run_tool("check", committed, regenerated, *tool)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("exactly the trusted files", result.stderr)

    def repository(self):
        committed = self.finalized()
        repository = self.root / "repository"
        result = self.run_tool("build-repository", committed, self.signatures, self.cache([
            ("org.other", "tool", "2.0", "tool-2.0.jar", b"unpinned"),
            ("org.other", "tool", "2.0", "tool-2.0.pom", b"tampered duplicate"),
            ("org.other", "tool", "2.0", "tool-2.0.pom.asc", b"unpinned signature")]), repository)
        self.assertEqual(0, result.returncode, result.stderr)
        return committed, repository

    def tampered(self, committed, repository, mutate, consistent_manifest=True):
        copy = self.root / f"copy-{len(list(self.root.glob('copy-*')))}"
        subprocess.run(["cp", "-a", str(repository), str(copy)], check=True)
        mutate(copy)
        if consistent_manifest:
            # A whole replaced cache entry would carry a matching manifest.
            files = sorted(p for p in copy.rglob("*") if p.is_file() and p.name != "verified-repository.sha256")
            (copy / "verified-repository.sha256").write_text("".join(
                f"{sha(p.read_bytes())}  {p.relative_to(copy).as_posix()}\n" for p in files))
        return self.run_tool("validate-repository", committed, self.signatures, copy)

    def test_repository_uses_module_urls_version_listings_and_pinned_signatures(self):
        committed, repository = self.repository()
        self.assertEqual(JAR, (repository / "org/example/lib/1.0/lib-1.0.jar").read_bytes())
        self.assertEqual(SIGNATURE, (repository / "org/example/lib/1.0/lib-1.0.jar.asc").read_bytes())
        self.assertFalse((repository / "org/other/tool/2.0/tool-2.0.jar").exists())
        self.assertFalse((repository / "org/other/tool/2.0/tool-2.0.pom.asc").exists())
        listing = (repository / "org/example/lib/maven-metadata.xml").read_text()
        self.assertIn("<version>0.9</version><version>1.0</version>", listing)
        self.assertEqual(0, self.run_tool("validate-repository", committed, self.signatures, repository).returncode)
        def add_unpinned_signed_version(root):
            version = root / "org/example/lib/0.8"
            version.mkdir()
            (version / "lib-0.8.pom").write_bytes(OLD_POM)
            (version / "lib-0.8.pom.asc").write_bytes(OLD_SIGNATURE)

        cases = {
            "pom": lambda r: (r / "org/other/tool/2.0/tool-2.0.pom").write_bytes(b"<project>evil</project>"),
            "listing": lambda r: (r / "org/example/lib/maven-metadata.xml").write_text(listing.replace("<version>1.0</version>", "")),
            "unpinned version with a genuine signature": add_unpinned_signed_version,
            "metadata index": lambda r: (r / "modules-2/metadata-2.107").mkdir(parents=True) or (r / "modules-2/metadata-2.107/descriptors.bin").write_bytes(b"x"),
            "missing": lambda r: (r / "org/example/lib/1.0/lib-1.0.jar").unlink(),
            "dropped signature": lambda r: (r / "org/example/lib/1.0/lib-1.0.jar.asc").unlink(),
            "substituted signature": lambda r: (r / "org/example/lib/0.9/lib-0.9.pom.asc").write_bytes(b"other signature"),
            "extra signature": lambda r: (r / "org/other/tool/2.0/tool-2.0.pom.asc").write_bytes(b"signature"),
        }
        for label, mutate in cases.items():
            result = self.tampered(committed, repository, mutate)
            self.assertNotEqual(0, result.returncode, label)
        stale = self.tampered(committed, repository, lambda r: None, consistent_manifest=False)
        self.assertEqual(0, stale.returncode, stale.stderr)
        broken = self.tampered(committed, repository,
                               lambda r: (r / "verified-repository.sha256").write_text(""), consistent_manifest=False)
        self.assertNotEqual(0, broken.returncode)

    def test_repository_requires_the_full_file_specific_signing_fingerprint(self):
        committed, repository = self.repository()
        original = committed.read_text()
        # Both full keys are in the real ring. Only one signed the fixture.
        wrong = "EAA4DA9D9A94DE207AD45C58907944958AEBAE0A"
        for label, forged in (("wrong signer", wrong), ("same long key ID", "0" * 24 + KEY[-16:])):
            with self.subTest(label):
                committed.write_text(original.replace(KEY, forged))
                result = self.run_tool("validate-repository", committed, self.signatures, repository)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("fingerprint" if forged == wrong else "missing from", result.stderr)
        committed.write_text(original)
        remaining = [line for line in self.signatures.read_text().splitlines() if "lib-0.9.pom" not in line]
        self.signatures.write_text("\n".join(remaining) + "\n")
        committed.write_text("\n".join(line for line in original.splitlines() if 'file="lib-0.9.pom"' not in line))
        result = self.run_tool("build-repository", committed, self.signatures, self.cache(), self.root / "downgraded")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("checksum-only artifacts", result.stderr)

    def test_rehashing_a_different_legitimately_signed_file_does_not_authenticate_this_file(self):
        committed, repository = self.repository()
        self.signatures.write_text(self.signatures.read_text().replace(sha(SIGNATURE), sha(OLD_SIGNATURE)))
        result = self.tampered(committed, repository, lambda r:
            (r / "org/example/lib/1.0/lib-1.0.jar.asc").write_bytes(OLD_SIGNATURE))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("OpenPGP verification failed", result.stderr)

    def test_repository_requires_every_pinned_file_and_signature(self):
        committed = self.finalized()
        files = self.cache()
        for path in files.rglob("tool-2.0.pom"):
            path.write_bytes(b"tampered")
        result = self.run_tool("build-repository", committed, self.signatures, files, self.root / "repository")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("missing or altered", result.stderr)
        files = self.cache()
        for path in files.rglob("lib-0.9.pom.asc"):
            path.unlink()
        result = self.run_tool("build-repository", committed, self.signatures, files, self.root / "repository-2")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("signature", result.stderr)


class Invocations(unittest.TestCase):
    """Every call of the tool passes the argument count its command requires."""

    def commands(self):
        spec = importlib.util.spec_from_file_location("gradle_verification_metadata", TOOL)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return {name: count for name, (_, count) in module.COMMANDS.items()}

    def invocations(self):
        sources = [*sorted((ROOT / ".github").rglob("*.yml")), ROOT / "Dockerfile",
                   *sorted((ROOT / "scripts").glob("*.sh"))]
        names = "|".join(map(re.escape, self.commands()))
        for source in sources:
            text = source.read_text(encoding="utf-8")
            # Shell arrays that hold the tool, such as tool=(python3 -I -B .../gradle-verification-metadata.py).
            aliases = re.findall(r"(\w+)=\([^)\n]*gradle-verification-metadata\.py\)", text)
            callers = [r"gradle-verification-metadata\.py"] + [re.escape(f'"${{{a}[@]}}"') for a in aliases]
            pattern = re.compile(rf"(?:{'|'.join(callers)})[ \t]+({names})(?=[ \t\n;)|&])(.*)")
            # Join backslash continuations, keeping each command's first line number.
            logical, start, pending = [], 0, ""
            for number, line in enumerate(text.splitlines(), 1):
                if not pending:
                    start = number
                if line.endswith("\\"):
                    pending += line[:-1] + " "
                    continue
                logical.append((start, pending + line))
                pending = ""
            for number, line in logical:
                for match in pattern.finditer(line):
                    lexer = shlex.shlex(match.group(2), posix=True, punctuation_chars=True)
                    lexer.whitespace_split = True
                    arguments = []
                    for token in lexer:
                        if token and set(token) <= set(";&|()<>"):
                            break
                        arguments.append(token)
                    yield source.relative_to(ROOT).as_posix(), number, match.group(1), arguments

    def test_every_invocation_matches_the_command_arity(self):
        required = self.commands()
        found = list(self.invocations())
        for source, number, command, arguments in found:
            with self.subTest(f"{source}:{number} {command}"):
                self.assertEqual(required[command], len(arguments), arguments)
        seen = {(source, command) for source, _, command, _ in found}
        # Guard against a lint that silently matches nothing.
        provision = ".github/actions/provision-gradle-verified-repository/action.yml"
        consumer = ".github/actions/use-verified-gradle-repository/action.yml"
        for expected in ((provision, "build-repository"),
                         ("scripts/archival-gradle-install.sh", "validate-repository"),
                         ("scripts/gradle-dependency-verification.sh", "finalize"),
                         ("scripts/gradle-dependency-verification.sh", "check")):
            self.assertIn(expected, seen)
        for source in (provision, consumer, ".github/workflows/ci.yml"):
            self.assertEqual(1, sum(1 for s, _, c, _ in found if (s, c) == (source, "validate-repository")), source)

    def test_the_lint_detects_a_missing_argument(self):
        lexer = shlex.shlex('gradle/verification-metadata.xml "$R"; echo done', posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
        self.assertEqual(["gradle/verification-metadata.xml", "$R", ";", "echo", "done"], tokens)
        self.assertNotEqual(self.commands()["validate-repository"], tokens.index(";"))


if __name__ == "__main__":
    unittest.main()
