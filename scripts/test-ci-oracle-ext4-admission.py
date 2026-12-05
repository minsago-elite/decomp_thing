#!/usr/bin/env python3
"""Unprivileged parser, ownership-refusal and CLI controls; never mounts anything."""
from __future__ import annotations

import copy
import errno
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ext4_admission_fixture", ROOT / "scripts/ci-oracle-ext4-admission.py")
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


def state():
    images = {name: {"mountId": index, "loop": {"rdev": os.makedev(7, index)}}
              for name, index in (("original", 10), ("replacement", 11))}
    mounts = [{"id": index, "parent": 9, "device": f"7:{index}", "root": "/",
               "path": str(fixture.PATHS[path]), "options": sorted(fixture.BASE_OPTIONS.split(',')),
               "type": "ext4", "source": f"/dev/loop{index}", "superOptions": ["rw"]}
              for path, index in (("scratch", 10), ("replacement", 11))]
    parent = {"id": 9, "parent": 1, "device": "0:999", "root": "/", "path": str(fixture.PARENT),
              "options": sorted(fixture.BASE_OPTIONS.split(',')), "type": "tmpfs", "optional": [],
              "source": "tmpfs", "superOptions": ["rw"]}
    return {"mode": "ready", "images": images, "mounts": mounts + [parent], "parentMount": parent}


class CliTests(unittest.TestCase):
    def test_invalid_arguments_refuse_before_privilege_or_filesystem_access(self):
        for arguments in ([], ["unknown"], ["inspect", "/other"], ["prepare", "--path=/other"]):
            with self.subTest(arguments=arguments), patch.object(fixture.os, "geteuid", side_effect=AssertionError("privilege probe")), redirect_stderr(io.StringIO()):
                self.assertEqual(fixture.main(arguments), 64)

    def test_every_action_refuses_unprivileged_before_state_or_commands(self):
        for action in sorted(fixture.ACTIONS):
            with self.subTest(action=action), patch.object(fixture.os, "geteuid", return_value=1000), \
                 patch.object(fixture, "run", side_effect=AssertionError("utility ran")), \
                 patch.object(fixture, "load", side_effect=AssertionError("state read")), redirect_stderr(io.StringIO()):
                self.assertEqual(fixture.main([action]), 77)

    def test_real_cli_rejects_unknown_action(self):
        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "scripts/ci-oracle-ext4-admission.py"), "unknown"],
                                capture_output=True, timeout=5, env={})
        self.assertEqual(result.returncode, 64)
        self.assertEqual(result.stdout, b"")


class MountInventoryTests(unittest.TestCase):
    def test_parser_preserves_mount_identity_flags_and_escaped_paths(self):
        rows = fixture.mount_table("42 1 7:10 / /var/lib/with\\040space rw,nosuid,nodev,noexec,noatime shared:2 - ext4 /dev/loop10 rw\n")
        self.assertEqual(rows[0]["id"], 42)
        self.assertEqual(rows[0]["path"], "/var/lib/with space")
        self.assertEqual(rows[0]["root"], "/")
        self.assertEqual(rows[0]["options"], sorted(fixture.BASE_OPTIONS.split(',')))

    def test_duplicate_malformed_and_oversized_inventories_refuse(self):
        row = "42 1 7:10 / /root rw - ext4 /dev/loop10 rw\n"
        for text in (row + row, "no separator", "x" * (4 * 1024 * 1024 + 1)):
            with self.subTest(length=len(text)), self.assertRaises((fixture.FixtureError, ValueError)):
                fixture.mount_table(text)

    def test_ready_shape_requires_both_exact_ext4_mount_identities(self):
        fixture.verify_mount_shape(state())
        for field, value in (("id", 99), ("device", "7:99"), ("root", "/subtree"), ("type", "tmpfs"), ("path", "/unowned")):
            altered = state()
            altered["mounts"][0][field] = value
            with self.subTest(field=field), self.assertRaises(fixture.FixtureError):
                fixture.verify_mount_shape(altered)

    def test_missing_flags_require_the_declared_flag_to_actually_be_missing(self):
        for missing in ("nodev", "nosuid", "noexec", "noatime"):
            current = state()
            current["mode"] = f"missing-{missing}"
            with self.subTest(missing=missing), self.assertRaisesRegex(fixture.FixtureError, "was not established"):
                fixture.verify_mount_shape(current)
            current["mounts"][0]["options"].remove(missing)
            fixture.verify_mount_shape(current)
            current["mounts"][1]["options"].remove(missing)
            with self.assertRaises(fixture.FixtureError):
                fixture.verify_mount_shape(current)

    def test_readonly_requires_actual_ro_and_replacement_stays_rw(self):
        current = state()
        current["mode"] = "readonly"
        with self.assertRaises(fixture.FixtureError):
            fixture.verify_mount_shape(current)
        current["mounts"][0]["options"].remove("rw")
        current["mounts"][0]["options"].append("ro")
        fixture.verify_mount_shape(current)

    def test_replacement_moves_preserve_original_and_replacement_mount_ids(self):
        current = state()
        current["mode"] = "replace-root"
        current["mounts"][0]["path"] = str(fixture.PATHS["retained"])
        current["mounts"][1]["path"] = str(fixture.PATHS["scratch"])
        fixture.verify_mount_shape(current)
        current["mounts"][0]["id"], current["mounts"][1]["id"] = 11, 10
        with self.assertRaises(fixture.FixtureError):
            fixture.verify_mount_shape(current)

    def test_bind_subtree_and_alias_require_exact_owned_device_and_root(self):
        for mode, root in (("bind-subtree", "/subtree"), ("bind-alias", "/")):
            current = state()
            current["mode"] = mode
            extra = copy.deepcopy(current["mounts"][0])
            extra.update(id=12, root=root, path=str(fixture.PATHS["subtree" if mode == "bind-subtree" else "alias"]))
            current["mounts"].append(extra)
            fixture.verify_mount_shape(current)
            extra["device"] = "7:99"
            with self.subTest(mode=mode), self.assertRaises(fixture.FixtureError):
                fixture.verify_mount_shape(current)

    def test_tmpfs_and_nested_require_one_exact_extra_mount(self):
        for mode, path in (("tmpfs", fixture.PATHS["scratch"]), ("nested", fixture.PATHS["scratch"] / "nested")):
            current = state()
            current["mode"] = mode
            current["mounts"].append({"id": 12, "path": str(path), "type": "tmpfs", "root": "/"})
            fixture.verify_mount_shape(current)
            current["mounts"].append({"id": 13, "path": "/alien", "type": "tmpfs", "root": "/"})
            with self.subTest(mode=mode), self.assertRaises(fixture.FixtureError):
                fixture.verify_mount_shape(current)

    def test_shared_or_substituted_parent_mount_is_refused(self):
        current = state()
        current["parentMount"]["optional"] = ["shared:42"]
        with self.assertRaisesRegex(fixture.FixtureError, "private owned tmpfs"):
            fixture.verify_mount_shape(current)
        current = state()
        current["mounts"][0]["parent"] = 1
        with self.assertRaisesRegex(fixture.FixtureError, "mount shape"):
            fixture.verify_mount_shape(current)

    def test_extra_mount_in_ready_state_is_refused(self):
        current = state()
        current["mounts"].append({"id": 12})
        with self.assertRaisesRegex(fixture.FixtureError, "unexpected mount"):
            fixture.verify_mount_shape(current)


class OwnershipRefusalTests(unittest.TestCase):
    def setUp(self):
        (ROOT / "build").mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(prefix="ext4-admission-controls-", dir=ROOT / "build")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_canary_substitution_is_refused_without_modifying_it(self):
        replacement = self.root / "replacement"
        replacement.mkdir()
        canary = replacement / fixture.CANARY_NAME
        canary.write_text(fixture.CANARY_CONTENT, encoding="ascii")
        current = {"mode": "ready", "canary": fixture.identity(canary)}
        with patch.dict(fixture.PATHS, replacement=replacement):
            fixture.verify_canary(current)
            canary.write_bytes(b"alien replacement content")
            with self.assertRaisesRegex(fixture.FixtureError, "preserving residue"):
                fixture.verify_canary(current)
            self.assertEqual(canary.read_bytes(), b"alien replacement content")

    def test_cleanup_refuses_nonempty_companion_before_unmount_or_canary_removal(self):
        paths = {name: self.root / name for name in fixture.PATHS}
        for path in paths.values():
            path.mkdir()
        canary = paths["replacement"] / fixture.CANARY_NAME
        canary.write_text(fixture.CANARY_CONTENT, encoding="ascii")
        alien = paths["alias"] / "alien"
        alien.write_bytes(b"keep")
        with patch.dict(fixture.PATHS, paths), patch.object(fixture, "restore"), patch.object(fixture, "verify"), \
             patch.object(fixture, "run") as command:
            with self.assertRaises(fixture.FixtureError):
                fixture.cleanup({"mode": "ready"})
            command.assert_not_called()
        self.assertEqual(alien.read_bytes(), b"keep")
        self.assertEqual(canary.read_text(), fixture.CANARY_CONTENT)

    @contextmanager
    def tmpfs_fixture(self, mode):
        scratch = self.root / f"scratch-{mode}"
        scratch.mkdir()
        target = scratch
        if mode == "nested":
            target = scratch / "nested"
            target.mkdir()
        descriptor = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            mount_id = fixture.descriptor_mount_id(descriptor)
            device = os.fstat(descriptor).st_dev
        finally:
            os.close(descriptor)
        row = {"id": mount_id, "path": str(target), "type": "tmpfs", "root": "/",
               "device": f"{os.major(device)}:{os.minor(device)}",
               "options": sorted(fixture.BASE_OPTIONS.split(",")), "superOptions": ["rw"]}
        current = {"mode": mode, "fixtureDirectory": None, "mounts": [row]}
        if mode == "nested":
            current["fixtureDirectory"] = {"name": "nested", "identity": fixture.identity(target, directory=True)}
        inventory = copy.deepcopy(current["mounts"])

        # Model only kernel mount transitions, never invoke a real privileged utility.
        # Directory opens, descriptor mount IDs/devices and scans are real.
        def command(name, arguments):
            if name == "mount":
                self.assertEqual(arguments, ["-o", "remount,ro,nodev,nosuid,noexec,noatime", target])
                for key in ("options", "superOptions"):
                    inventory[0][key] = sorted("ro" if flag == "rw" else flag for flag in inventory[0][key])
            elif name == "umount":
                self.assertEqual(arguments, ["--", target])
                self.assertIn("ro", inventory[0]["superOptions"])
            else:
                self.fail(f"unexpected fixture utility {name}")

        def filesystem_flags(descriptor):
            return SimpleNamespace(f_flag=os.ST_RDONLY if "ro" in inventory[0]["superOptions"] else 0)

        with patch.dict(fixture.PATHS, scratch=scratch), \
             patch.object(fixture, "fixture_mounts", side_effect=lambda: copy.deepcopy(inventory)), \
             patch.object(fixture.os, "fstatvfs", side_effect=filesystem_flags), \
             patch.object(fixture, "run", side_effect=command) as utility, \
             patch.object(fixture, "snapshot") as snapshot:
            yield current, target, inventory, utility, snapshot

    def assert_tmpfs_residue_blocks_unmount(self, mode):
        with self.tmpfs_fixture(mode) as (current, target, inventory, utility, snapshot):
            residue = target / "residue"
            residue.write_bytes(b"keep")
            before = copy.deepcopy(current)
            for action in (fixture.restore, fixture.cleanup):
                with self.subTest(action=action.__name__):
                    inventory[:] = copy.deepcopy(current["mounts"])
                    utility.reset_mock()
                    with self.assertRaisesRegex(fixture.FixtureError, "tmpfs root has residue"):
                        action(current)
                    utility.assert_called_once_with("mount", ["-o", "remount,ro,nodev,nosuid,noexec,noatime", target])
                    snapshot.assert_not_called()
                    self.assertEqual(current, before)
                    self.assertEqual(residue.read_bytes(), b"keep")

    def test_tmpfs_residue_blocks_restore_and_cleanup_unmount(self):
        self.assert_tmpfs_residue_blocks_unmount("tmpfs")

    def test_nested_tmpfs_residue_blocks_restore_and_cleanup_unmount(self):
        self.assert_tmpfs_residue_blocks_unmount("nested")

    def test_late_write_after_scan_is_refused_by_readonly_remount(self):
        for mode in ("tmpfs", "nested"):
            with self.subTest(mode=mode), self.tmpfs_fixture(mode) as (current, target, inventory, utility, snapshot):
                scan = os.scandir
                attempts = []

                @contextmanager
                def after_scan(descriptor):
                    self.assertIsInstance(descriptor, int)
                    with scan(descriptor) as entries:
                        yield entries
                    # Model an unprivileged writer at the previous scan-to-unmount
                    # race boundary using the simulated kernel read-only state.
                    try:
                        if "ro" in inventory[0]["superOptions"]:
                            raise OSError(errno.EROFS, "read-only filesystem")
                        (target / "late").write_bytes(b"late")
                    except OSError as error:
                        attempts.append(error.errno)

                with patch.object(fixture.os, "scandir", side_effect=after_scan):
                    fixture.restore(current)
                self.assertEqual(attempts, [errno.EROFS])
                self.assertFalse((target / "late").exists())
                self.assertEqual([call.args[0] for call in utility.call_args_list], ["mount", "umount"])
                snapshot.assert_called_once_with(current, fixture.READY)

    def test_changed_mount_id_after_scan_refuses_unmount(self):
        for mode in ("tmpfs", "nested"):
            with self.subTest(mode=mode), self.tmpfs_fixture(mode) as (current, target, inventory, utility, snapshot):
                scan = os.scandir

                @contextmanager
                def after_scan(descriptor):
                    with scan(descriptor) as entries:
                        yield entries
                    inventory[0]["id"] += 1

                with patch.object(fixture.os, "scandir", side_effect=after_scan):
                    with self.assertRaisesRegex(fixture.FixtureError, "changed before unmount"):
                        fixture.restore(current)
                utility.assert_called_once_with("mount", ["-o", "remount,ro,nodev,nosuid,noexec,noatime", target])
                snapshot.assert_not_called()

    def test_changed_descriptor_mount_id_or_device_refuses_scan_and_unmount(self):
        for mode, field in (("tmpfs", "id"), ("nested", "device")):
            with self.subTest(mode=mode, field=field), self.tmpfs_fixture(mode) as (current, target, inventory, utility, snapshot):
                value = current["mounts"][0][field]
                current["mounts"][0][field] = inventory[0][field] = value + 1 if field == "id" else "0:0"
                with patch.object(fixture.os, "scandir") as scan:
                    with self.assertRaisesRegex(fixture.FixtureError, "directory descriptor mount identity changed"):
                        fixture.restore(current)
                scan.assert_not_called()
                utility.assert_called_once_with("mount", ["-o", "remount,ro,nodev,nosuid,noexec,noatime", target])
                snapshot.assert_not_called()

    def test_unconfirmed_readonly_remount_refuses_scan_and_unmount(self):
        with self.tmpfs_fixture("tmpfs") as (current, target, _, utility, snapshot):
            # Even a successful utility exit is insufficient if the original
            # mount inventory still reports a writable superblock.
            utility.side_effect = None
            with patch.object(fixture.os, "scandir") as scan:
                with self.assertRaisesRegex(fixture.FixtureError, "read-only state changed after remount"):
                    fixture.restore(current)
            scan.assert_not_called()
            utility.assert_called_once_with("mount", ["-o", "remount,ro,nodev,nosuid,noexec,noatime", target])
            snapshot.assert_not_called()

    def test_backing_inode_substitution_refuses_before_any_utility(self):
        record = {"file": {"device": 1, "inode": 2}, "loop": {"path": "/dev/loop1", "backingDevice": 1, "backingInode": 2}}
        with patch.object(fixture, "identity", return_value=record["file"]), \
             patch.object(fixture, "loop_identity", return_value={**record["loop"], "backingInode": 3}), \
             patch.object(fixture, "run") as command:
            with self.assertRaises(fixture.FixtureError):
                fixture.verify_image("original", record)
            command.assert_not_called()

    def test_directory_enumeration_stops_at_population_bound(self):
        for index in range(3):
            (self.root / str(index)).write_bytes(b"keep")
        with self.assertRaisesRegex(fixture.FixtureError, "population bound"):
            fixture.entry_names(self.root, 2)
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ["0", "1", "2"])


class UtilityTransportTests(unittest.TestCase):
    def test_expired_action_refuses_before_launch(self):
        with patch.object(fixture, "_deadline", time.monotonic() - 1), patch.dict(fixture.COMMANDS, probe=sys.executable), \
             patch.object(fixture.subprocess, "Popen") as child:
            with self.assertRaisesRegex(fixture.FixtureError, "before a utility launch"):
                fixture.run("probe", [])
            child.assert_not_called()

    def test_unprivileged_python_output_is_bounded_during_read(self):
        with patch.object(fixture, "_deadline", time.monotonic() + 5), patch.dict(fixture.COMMANDS, probe=sys.executable):
            with self.assertRaisesRegex(fixture.FixtureError, "output exceeds"):
                fixture.run("probe", ["-I", "-S", "-B", "-c", "import sys,time;sys.stdout.write('x'*8192);sys.stdout.flush();time.sleep(2)"])

    def test_exited_leader_cannot_leave_an_owned_child_after_success_or_failure(self):
        (ROOT / "build").mkdir(exist_ok=True)
        program = """import os,sys,time
child = os.fork()
if child == 0:
    for fd in (0, 1, 2):
        os.close(fd)
    time.sleep(0.2)
    with open(sys.argv[1], 'w') as out:
        out.write('child escaped cleanup')
    os._exit(0)
os._exit(int(sys.argv[2]))
"""
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            for code in (0, 7):
                marker = Path(directory) / f"child-{code}"
                with self.subTest(code=code), patch.object(fixture, "_deadline", time.monotonic() + 5), \
                     patch.dict(fixture.COMMANDS, probe=sys.executable):
                    if code:
                        with self.assertRaisesRegex(fixture.FixtureError, "exit 7"):
                            fixture.run("probe", ["-I", "-S", "-B", "-c", program, str(marker), str(code)])
                    else:
                        self.assertEqual(fixture.run("probe", ["-I", "-S", "-B", "-c", program, str(marker), str(code)]), "")
                time.sleep(0.3)
                self.assertFalse(marker.exists(), "owned descendant survived utility completion")

    def test_unprivileged_python_timeout_terminates_and_reaps_owned_child(self):
        with patch.object(fixture, "_deadline", time.monotonic() + 0.05), patch.dict(fixture.COMMANDS, probe=sys.executable):
            started = time.monotonic()
            with self.assertRaisesRegex(fixture.FixtureError, "deadline"):
                fixture.run("probe", ["-I", "-S", "-B", "-c", "import time;time.sleep(10)"])
            self.assertLess(time.monotonic() - started, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
