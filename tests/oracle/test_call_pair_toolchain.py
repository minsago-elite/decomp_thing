"""Bounded controls for the registered toolchain verifier, using authored metadata."""

import copy
import io
import lzma
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from oracle.call_pairs.toolchain import __main__ as toolchain
from oracle.call_pairs.toolchain.__main__ import verify_inputs
from oracle.call_pairs.toolchain.environment import check_selected, root_digest, sandbox, trace_tools
from oracle.call_pairs.toolchain.metadata import (VerificationError, check_file, compare_versions,
                                                 encode, identity, resolve)


def fixture_dir(test):
    build = Path(__file__).resolve().parents[2] / "build"
    build.mkdir(exist_ok=True)
    temporary = tempfile.TemporaryDirectory(dir=build, prefix="t-")
    test.addCleanup(temporary.cleanup)
    return Path(temporary.name)


class ToolchainMetadataControls(unittest.TestCase):
    def setUp(self):
        self.inputs = fixture_dir(self)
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

    def test_real_gnupg_verifies_authored_release_and_rejects_changes(self):
        home = self.inputs / "g"
        home.mkdir(mode=0o700)
        cleanup = ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"]
        self.addCleanup(subprocess.run, cleanup, check=True, timeout=20)
        gpg = ["gpg", "--homedir", str(home), "--no-options", "--batch", "--disable-dirmngr",
               "--pinentry-mode", "loopback", "--passphrase", ""]
        uid = "Call-pair toolchain fixture"
        subprocess.run([*gpg, "--quick-generate-key", uid, "rsa2048", "sign", "0"],
                       check=True, capture_output=True, timeout=30)
        listing = subprocess.check_output([*gpg, "--with-colons", "--list-keys", uid],
                                          text=True, timeout=20)
        fingerprints = [line.split(":")[9] for line in listing.splitlines()
                        if line.startswith("fpr:")]
        fingerprint, = fingerprints
        key = self.inputs / self.pin["keys"][0]["name"]
        key.write_bytes(subprocess.check_output([*gpg, "--armor", "--export", fingerprint],
                                               timeout=20))
        self.pin["keys"][0].update(identity(key), signer=fingerprint, primary=fingerprint)
        release = self.inputs / "InRelease"

        def sign(plaintext):
            signed = subprocess.check_output([*gpg, "--local-user", fingerprint,
                                              "--digest-algo", "SHA256", "--clearsign"],
                                             input=plaintext.encode(), timeout=20)
            release.write_bytes(signed)
            self.pin["release"] = identity(release)
            return signed

        signed = sign(self.release_text)
        with (patch.object(socket, "socket", side_effect=AssertionError("network access")),
              redirect_stdout(io.StringIO()) as status,
              patch("subprocess.run", wraps=subprocess.run) as processes):
            self.assertEqual(verify_inputs(self.inputs, self.pin, self.lock, self.inputs), self.lock)
            self.assertIn(f"VALIDSIG {fingerprint}", status.getvalue())
        self.assertEqual([call.args[0][0] for call in processes.call_args_list], ["gpg", "gpgv"])

        with redirect_stdout(io.StringIO()):
            with self.subTest(failure="valid signature from a mismatched signer"):
                self.pin["keys"][0]["signer"] = "D" * 40
                with self.assertRaisesRegex(VerificationError, "signer set differs"):
                    verify_inputs(self.inputs, self.pin, self.lock, self.inputs)
                self.pin["keys"][0]["signer"] = fingerprint
            with self.subTest(failure="signed plaintext changed after the outer pin was updated"):
                changed = signed.replace(b"Origin: Fixture", b"Origin: Altered", 1)
                self.assertNotEqual(changed, signed)
                release.write_bytes(changed)
                self.pin["release"] = identity(release)
                with self.assertRaisesRegex(VerificationError, "gpgv failed"):
                    verify_inputs(self.inputs, self.pin, self.lock, self.inputs)
            with self.subTest(failure="correctly signed index commitment differs"):
                sign(self.release_text.replace(self.pin["index"]["sha256"], "0" * 64))
                with self.assertRaisesRegex(VerificationError, "signed binary-index commitment"):
                    verify_inputs(self.inputs, self.pin, self.lock, self.inputs)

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
        self.root = fixture_dir(self) / "root"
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


class RegisteredToolchainControls(unittest.TestCase):
    def test_frozen_pins_match_the_package_and_observation_locks(self):
        data = toolchain._DATA
        pin = toolchain.read_json(data / "profile.json")
        lock = toolchain.read_json(data / "packages.lock.json")
        observed = toolchain.read_json(data / "observed.lock.json")
        self.assertEqual(pin["snapshot"].rsplit("/", 1)[-1], "20261121T093758Z")
        self.assertEqual(pin["release_fields"]["Version"], "13.8")
        self.assertEqual(pin["release"], {
            "size": 140420,
            "sha256": "bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870",
        })
        self.assertEqual(pin["index"], {
            "path": "main/binary-amd64/Packages.xz",
            "size": 9679304,
            "sha256": "be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412",
        })
        self.assertEqual(pin["common_flags"], ["-g", "-gdwarf-5", "-fno-lto"])
        self.assertEqual(pin["optimizations"], ["-O0", "-O2"])
        self.assertEqual(observed["schema"], 2)
        self.assertEqual(observed["bindings"]["profile"], identity(data / "profile.json"))
        self.assertEqual(observed["bindings"]["packages"], identity(data / "packages.lock.json"))
        self.assertRegex(observed["bindings"]["root_sha256"], r"^[0-9a-f]{64}$")
        packages = {row["name"]: row for row in lock["packages"]}
        self.assertEqual(len(packages), len(lock["packages"]))
        for name, version in (pin["roots"] | pin["revision_choices"]).items():
            self.assertEqual(packages[name]["version"], version)
        for row in observed["files"].values():
            self.assertIn(row["package"], packages)
        self.assertEqual(set(pin["drivers"]), set(observed["lookup"]))
        assembler = "/usr/bin/x86_64-linux-gnu-as"
        linker = "/usr/bin/x86_64-linux-gnu-ld.bfd"
        self.assertEqual(observed["tools"]["gcc-collect2-linker"], linker)
        for name, lookup in observed["lookup"].items():
            self.assertIn(lookup["driver"], observed["files"])
            self.assertEqual(set(lookup["dispatch"]), set(pin["optimizations"]))
            for children in lookup["dispatch"].values():
                self.assertEqual(children[1], assembler)
                self.assertTrue(all(path in observed["files"] for path in children))
                if name.startswith("clang"):
                    self.assertEqual(children[2], linker)


class ToolchainReplayControls(unittest.TestCase):
    def setUp(self):
        build = fixture_dir(self)
        data = build / "data"
        data.mkdir()
        inputs = build / "inputs"
        inputs.mkdir()
        self.root = build / "root"
        self.report = build / "receipt.json"
        self.stage = build / "stage"
        (self.stage / "usr/include").mkdir(parents=True)
        (self.stage / "usr/include/stdio.h").write_text("header")
        (self.stage / "bin").symlink_to("usr/bin")
        (self.stage / "usr/bin").mkdir()
        driver = self.stage / "usr/bin/gcc-14"
        driver.write_text("driver")
        driver.chmod(0o755)
        self.pin = {"drivers": {"gcc-c": ["/usr/bin/gcc-14", "-B/usr/bin/", "-fuse-ld=bfd"]},
                    "optimizations": ["-O0", "-O2"], "common_flags": ["-g", "-gdwarf-5", "-fno-lto"]}
        profile = data / "profile.json"
        profile.write_text(encode(self.pin))
        lock = data / "packages.lock.json"
        lock.write_text(encode({"schema": 1, "packages": []}))
        self.observed = {"schema": 1, "versions": {"/usr/bin/gcc-14": "fixture 14"}}
        self.expected = {**self.observed, "schema": 2,
                         "bindings": {"profile": identity(profile), "packages": identity(lock),
                                      "root_sha256": root_digest(self.stage)}}
        self.observation = data / "observed.lock.json"
        self.observation.write_text(encode(self.expected))
        self.replay_args = ("replay", inputs, self.root, self.report)
        self.check_args = ("check", self.root, self.report)
        self.run_args = ("run", self.root, self.report, "gcc-c", "--optimization=-O2", "--version")
        self.enterContext(patch.multiple(toolchain, _BUILD=build, _DATA=data))
        self.addCleanup(os.umask, os.umask(0o022))

    def cli(self, *args, error=None):
        with (patch.object(sys, "argv", ["toolchain", *map(str, args)]),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as stderr):
            self.assertEqual(toolchain.main(), int(error is not None), stderr.getvalue())
        if error is not None:
            self.assertIn(error, stderr.getvalue())

    def replay(self, error=None):
        def extract(root, _inputs, _lock):
            shutil.copytree(self.stage, root, symlinks=True)
            return {}

        with (patch.object(toolchain, "verify_inputs", return_value={}),
              patch.object(toolchain, "construct", side_effect=extract),
              patch.object(toolchain, "observe", return_value=self.observed)):
            self.cli(*self.replay_args, error=error)

    def assert_dispatch_fails(self, error, *args):
        with patch("subprocess.run") as dispatch:
            self.cli(*(args or self.run_args), error=error)
        dispatch.assert_not_called()

    def test_replay_receipt_allows_check_and_registered_dispatch(self):
        self.replay()
        self.cli(*self.check_args)
        with patch("subprocess.run") as dispatch:
            self.cli(*self.run_args)
        argv, = dispatch.call_args.args
        self.assertEqual(argv[:2], ["bwrap", "--unshare-all"])
        self.assertEqual(argv.count("--chdir"), 1)
        self.assertEqual(argv[argv.index("--") + 1:],
                         [*self.pin["drivers"]["gcc-c"], *self.pin["common_flags"], "-O2", "--version"])
        self.assert_dispatch_fails("unregistered profile", *self.run_args[:3], "host-gcc",
                                   *self.run_args[4:])
        self.assert_dispatch_fails("unregistered optimization", *self.run_args[:4],
                                   "--optimization=-O3", "--version")

    def test_missing_or_mutated_header_blocks_check_and_dispatch(self):
        self.assert_dispatch_fails("No such file or directory")
        self.replay()
        header = self.root / "usr/include/stdio.h"
        header.unlink()
        for replacement in (None, "HEADER"):
            with self.subTest(replacement=replacement):
                if replacement is not None:
                    header.write_text(replacement)
                self.cli(*self.check_args, error="root manifest")
                self.assert_dispatch_fails("root manifest")

    def test_identical_unverified_root_and_malformed_or_stale_receipts_fail(self):
        self.replay()
        copied = self.root.with_name("copy")
        shutil.copytree(self.root, copied, symlinks=True)
        self.assertEqual(root_digest(copied), root_digest(self.root))
        self.assert_dispatch_fails("missing replay receipt", "run", copied,
                                   copied.with_suffix(".json"), *self.run_args[3:])
        self.assert_dispatch_fails("replay receipt differs", "run", copied, self.report,
                                   *self.run_args[3:])
        self.expected["versions"] = {}
        self.observation.write_text(encode(self.expected))
        self.assert_dispatch_fails("replay receipt differs")
        self.report.write_text("{corrupt")
        self.assert_dispatch_fails("replay receipt differs")

    def test_observation_mismatch_cannot_publish_a_receipt(self):
        self.observed = {**self.observed, "versions": {}}
        self.replay(error="offline tool observations differ in versions")
        self.assertTrue(self.root.is_dir())
        self.assertFalse(self.report.exists())
        self.assert_dispatch_fails("missing replay receipt")

    def test_receipt_requires_exact_profile_and_package_lock_bytes(self):
        self.replay()
        for name in ("profile.json", "packages.lock.json"):
            with self.subTest(name=name):
                path = self.observation.with_name(name)
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assert_dispatch_fails(f"{name} differs from committed observation")
                path.write_bytes(original)

    def test_overlapping_scratch_or_report_fails_before_use(self):
        overlapping = self.root.with_name("call-pair-toolchain-tmp")
        self.assert_dispatch_fails("paths overlap", "run", overlapping,
                                   self.report, *self.run_args[3:])
        self.cli(*self.replay_args[:2], overlapping, self.report, error="paths overlap")
        self.cli("check", self.root, self.root / "receipt.json", error="paths overlap")

    def test_manifest_tracks_modes_and_aliases_but_ignores_timestamps(self):
        self.replay()
        driver = self.root / "usr/bin/gcc-14"
        os.utime(driver, (1, 1))
        self.cli(*self.check_args)
        driver.chmod(0o644)
        self.assert_dispatch_fails("root manifest")
        driver.chmod(0o755)
        alias = self.root / "bin"
        alias.unlink()
        alias.symlink_to("/usr/bin")
        self.assert_dispatch_fails("root manifest")


if __name__ == "__main__":
    unittest.main()
