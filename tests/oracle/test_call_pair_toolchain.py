"""Bounded controls for the registered toolchain verifier, using authored metadata."""

import copy
import io
import lzma
import os
import socket
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from oracle.call_pairs.toolchain.__main__ import verify_inputs
from oracle.call_pairs.toolchain.environment import check_selected, sandbox, trace_tools
from oracle.call_pairs.toolchain.metadata import (VerificationError, check_file, compare_versions,
                                                 identity, resolve)


class ToolchainMetadataControls(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[2] / "build"
        build.mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=build, prefix="tcp-")
        self.addCleanup(temporary.cleanup)
        self.inputs = Path(temporary.name)
        (self.inputs / "packages").mkdir()
        key = self.inputs / "verifier-fixture.asc"
        key.write_text("authored input for the GnuPG boundary stub\n")
        release = self.inputs / "InRelease"
        release.write_text("authored signed-input placeholder\n")
        self.package = {"name": "driver", "architecture": "amd64", "version": "14.2-3",
                        "depends": "runtime (>= 1:2.0)", "pre_depends": ""}
        self.runtime = {"name": "runtime", "architecture": "all", "version": "1:2.0-1",
                        "depends": "", "pre_depends": ""}
        for row in (self.package, self.runtime):
            payload = self.inputs / row["name"]
            payload.write_text(f"authored {row['name']} package bytes\n")
            row.update(identity(payload), origin="Fixture",
                       path=f"pool/main/d/driver/{row['name']}.deb",
                       source={"name": row["name"], "version": row["version"]})
            payload.rename(self.package_path(row))

        self.index = self.inputs / "Packages.xz"
        self.write_index()
        self.signer = "A" * 40
        self.primary = "B" * 40
        self.pin = {
            "release": identity(release),
            "release_fields": {"Origin": "Fixture", "Version": "1"},
            "keys": [{"name": key.name, **identity(key),
                      "signer": self.signer, "primary": self.primary}],
            "index": {"path": "main/binary-amd64/Packages.xz", **identity(self.index)},
            "origin": "Fixture",
            "roots": {"driver": "14.2-3"},
            "revision_choices": {},
        }
        self.release_text = self.release_record(self.pin["index"])
        self.lock = {"schema": 1, "packages": [self.package, self.runtime]}
        self.status = f"[GNUPG:] VALIDSIG {self.signer} 2026-11-21 0 0 4 0 1 8 01 {self.primary}\n"
        self.verifier_exit = 0
        self.commands = []

    def package_path(self, row):
        return self.inputs / "packages" / f"{row['sha256']}.deb"

    def write_index(self):
        index = ""
        for row in (self.package, self.runtime):
            index += (
                f"Package: {row['name']}\nArchitecture: {row['architecture']}\n"
                f"Version: {row['version']}\nDepends: {row['depends']}\n"
                f"Pre-Depends: {row['pre_depends']}\nFilename: {row['path']}\n"
                f"Size: {row['size']}\nSHA256: {row['sha256']}\n\n"
            )
        self.index.write_bytes(lzma.compress(index.encode()))

    @staticmethod
    def release_record(index):
        return (f"Origin: Fixture\nVersion: 1\nArchitectures: all amd64\nComponents: main\n"
                f"SHA256:\n {index['sha256']} {index['size']} {index['path']}\n")

    def refresh_index_commitment(self):
        self.write_index()
        self.pin["index"].update(identity(self.index))
        self.release_text = self.release_record(self.pin["index"])

    def verifier(self, command, **options):
        """Supply only the external processes' documented protocol and verified plaintext."""
        self.commands.append(command[0])
        dest = Path(command[command.index("--output") + 1])
        if command[0] == "gpg":
            self.assertIn("--no-options", command)
            self.assertIn("--no-autostart", command)
            dest.write_text("dearmored fixture")
            return subprocess.CompletedProcess(command, 0)
        self.assertEqual(command[0], "gpgv")
        self.assertIn("--keyring", command)
        self.assertEqual(command[-1], str(self.inputs / "InRelease"))
        dest.write_text(self.release_text)
        return subprocess.CompletedProcess(command, self.verifier_exit, self.status, "")

    def verify(self):
        with (patch("subprocess.run", side_effect=self.verifier),
              patch.object(socket, "socket", side_effect=AssertionError("network access")),
              redirect_stdout(io.StringIO())):
            return verify_inputs(self.inputs, self.pin, self.lock, self.inputs)

    def test_successful_offline_verification_only_calls_gnupg(self):
        self.assertEqual(self.verify(), self.lock)
        self.assertEqual(self.commands, ["gpg", "gpgv"])

    def test_incorrect_signature(self):
        self.verifier_exit = 1
        self.status = "[GNUPG:] BADSIG untrusted fixture\n"
        with self.assertRaisesRegex(VerificationError, "gpgv failed"):
            self.verify()

    def test_incorrect_signer(self):
        self.status = self.status.replace(self.signer, "C" * 40)
        with self.assertRaisesRegex(VerificationError, "signer set"):
            self.verify()

    def test_changed_key(self):
        (self.inputs / self.pin["keys"][0]["name"]).write_text("replacement")
        with self.assertRaisesRegex(VerificationError, "SHA-256 mismatch"):
            self.verify()
        self.assertEqual(self.commands, [])

    def test_changed_index(self):
        self.index.write_bytes(b"changed index")
        with self.assertRaisesRegex(VerificationError, "SHA-256 mismatch"):
            self.verify()

    def test_signed_index_commitment_differs(self):
        self.release_text = self.release_text.replace(self.pin["index"]["sha256"], "0" * 64)
        with self.assertRaisesRegex(VerificationError, "signed binary-index commitment"):
            self.verify()

    def test_wrong_architecture(self):
        self.package["architecture"] = "all"
        self.refresh_index_commitment()
        with self.assertRaisesRegex(VerificationError, "wrong architecture"):
            self.verify()

    def test_wrong_version(self):
        self.package["version"] = "14.2-2"
        self.refresh_index_commitment()
        with self.assertRaisesRegex(VerificationError, "does not satisfy = 14.2-3"):
            self.verify()

    def test_missing_package(self):
        self.package_path(self.package).unlink()
        with self.assertRaisesRegex(VerificationError, "missing or nonregular input"):
            self.verify()

    def test_changed_package_of_same_length(self):
        path = self.package_path(self.runtime)
        path.write_bytes(b"0" * path.stat().st_size)
        with self.assertRaisesRegex(VerificationError, "SHA-256 mismatch"):
            self.verify()

    def test_inconsistent_dependency(self):
        self.package["depends"] = "runtime (>= 1:2.0-2)"
        self.refresh_index_commitment()
        with self.assertRaisesRegex(VerificationError, "does not satisfy >= 1:2.0-2"):
            self.verify()

    def test_lock_cannot_change_authenticated_package_mapping(self):
        self.lock = copy.deepcopy(self.lock)
        self.lock["packages"][0]["path"] = self.runtime["path"]
        with self.assertRaisesRegex(VerificationError, "package lock differs"):
            self.verify()

    def test_debian_version_order(self):
        for older, newer in (("2.0", "1:1.0"), ("2.39", "2.44-3"), ("1.0~rc1", "1.0"),
                             ("1.0-2+b2", "1.0-2+b10"), ("1.0a", "1.0+1")):
            with self.subTest(older=older, newer=newer):
                self.assertLess(compare_versions(older, newer), 0)
                self.assertGreater(compare_versions(newer, older), 0)
        self.assertEqual(compare_versions("1.0-00", "1.0"), 0)

    def test_ambiguous_dependency_requires_pinned_choice(self):
        plain = lzma.decompress(self.index.read_bytes())
        self.index.write_bytes(lzma.compress(plain + plain[plain.index(b"Package: runtime"):].replace(
            b"Version: 1:2.0-1", b"Version: 1:2.0-0")))
        with self.assertRaisesRegex(VerificationError, "ambiguous amd64/all package: runtime"):
            resolve(self.index, self.pin)
        self.pin["revision_choices"]["runtime"] = self.runtime["version"]
        self.assertEqual(resolve(self.index, self.pin), self.lock)


class ToolchainSelectionControls(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[2] / "build"
        build.mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=build, prefix="tcs-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "root"
        self.tool = "/usr/bin/x86_64-linux-gnu-as"
        locked = self.root / self.tool.lstrip("/")
        locked.parent.mkdir(parents=True)
        locked.write_text("locked executable fixture")
        locked.chmod(0o755)
        self.owners = {self.tool: "binutils-x86-64-linux-gnu"}
        self.alias = locked.with_name("as")
        self.alias.symlink_to(self.tool)

    def test_absolute_alias_resolves_inside_guest(self):
        self.assertEqual(check_selected(self.root, self.owners, "/usr/bin/as", self.tool), self.tool)
        result = trace_tools(self.root, self.owners, ' "/usr/bin/as" --64\n', [self.tool])
        self.assertEqual(result, [self.tool])

    def test_alias_cannot_resolve_to_host_file(self):
        host_only = self.root.parent / "as"
        host_only.write_text("host executable fixture")
        host_only.chmod(0o755)
        self.alias.unlink()
        self.alias.symlink_to(host_only)
        with self.assertRaises(FileNotFoundError):
            check_selected(self.root, self.owners, "/usr/bin/as", self.tool)

    def test_unqualified_subprocess_cannot_fall_back_to_host_path(self):
        with self.assertRaisesRegex(VerificationError, "unexpected compiler child"):
            trace_tools(self.root, self.owners, ' "as" --64\n', [self.tool])
        with patch.dict(os.environ, {"PATH": "/host/bin", "LD_LIBRARY_PATH": "/host/lib"}):
            argv = sandbox(self.root)
        self.assertIn("--unshare-all", argv)
        self.assertIn("--clearenv", argv)
        self.assertEqual(argv[argv.index("PATH") + 1], "/usr/bin")
        self.assertNotIn("/host/bin", argv)
        self.assertNotIn("/host/lib", argv)

    def test_package_input_cannot_be_a_symlink(self):
        real = self.root / self.tool.lstrip("/")
        with self.assertRaisesRegex(VerificationError, "missing or nonregular input"):
            check_file(self.alias, identity(real))


if __name__ == "__main__":
    unittest.main()
