#!/usr/bin/python3
"""Pure/unprivileged controls; these do not qualify any mounted kernel case."""
import contextlib
import errno
import importlib.util
import os
import signal
from pathlib import Path
import struct
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

mut = load('reset_mutations', 'oracle-ext4-reset-fixture-mutations.py')
core = load('reset_mutation_test_core', 'oracle-ext4-reset.py')
BUILD = HERE.parent / 'build/issue933-evidence/mutation-controls'
BUILD.mkdir(parents=True, exist_ok=True)


class FileMutationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=BUILD)
        self.root = Path(self.temp.name)
        self.private = self.root / 'private'
        self.private.mkdir()
        self.original = self.private / 'image'
        self.original.write_bytes(b'original backing bytes')
        self.patcher = patch.object(mut, 'PRIVATE', self.private)
        self.patcher.start()
        self.subject = object.__new__(mut.Mutations)
        self.subject.core = core
        self.subject.before_cleanup = lambda: None
        self.subject.state = {'image': core.file_identity(self.original)}
        # These ordinary test files are deliberately unprivileged. The live
        # constructor and replacement checks still require root ownership.
        actual = core.file_identity
        def fake_identity(path):
            result = actual(path)
            result['uid'] = 0
            return result
        self.fake = types.SimpleNamespace(file_identity=fake_identity, fd_identity=lambda fd: dict(core.fd_identity(fd), uid=0),
                                          mount_table=lambda: [])
        self.subject.core = self.fake
        self.subject.state['image'] = fake_identity(self.original)

    def tearDown(self):
        self.patcher.stop()
        self.temp.cleanup()

    def prepare_plain_scratch(self):
        self.subject.scratch = self.root / 'scratch'
        self.subject.scratch.mkdir()
        self.subject.record = {'root': self.subject._id(self.subject.scratch)}
        self.subject._original_mount = lambda path: {'path': str(self.subject.scratch), 'id': 42, 'device': '7:12'}

    def test_real_unprivileged_holder_child_retains_renamed_root_then_is_reaped(self):
        self.prepare_plain_scratch()
        retained = self.root / 'retained-root'
        with self.subject.held_filesystem_file() as facts:
            self.assertNotEqual(os.getpid(), facts['holderPid'])
            self.assertEqual(facts['holderStartTicks'], mut.process_start(facts['holderPid']))
            self.assertTrue(facts['pidfdPinned'])
            self.assertFalse(facts['reaped'])
            with os.scandir('/proc/self/fd') as descriptors:
                for entry in descriptors:
                    with contextlib.suppress(FileNotFoundError):
                        current = os.stat(entry.path)
                        self.assertNotIn((current.st_dev, current.st_ino),
                            ((facts['root']['device'], facts['root']['inode']),
                             (facts['file']['device'], facts['file']['inode'])))
            self.subject.scratch.rename(retained)
            self.assertEqual(mut.CANARY, (retained / 'fixture-canary').read_bytes())
        self.assertTrue(facts['reaped'])
        self.assertTrue(os.WIFSIGNALED(facts['waitStatus']))
        self.assertEqual(signal.SIGKILL, os.WTERMSIG(facts['waitStatus']))
        self.assertTrue(facts['cleanup'])
        self.assertEqual(facts['canaryBeforeSha256'], facts['canaryAfterSha256'])
        self.assertFalse((retained / 'fixture-canary').exists())
        with self.assertRaises(ChildProcessError):
            os.waitpid(facts['holderPid'], os.WNOHANG)

    def test_live_probe_guard_reaps_holder_but_preserves_canary(self):
        self.prepare_plain_scratch()
        context = self.subject.held_filesystem_file()
        facts = context.__enter__()
        def refuse():
            raise mut.MutationError('live oracle probe')
        self.subject.before_cleanup = refuse
        with self.assertRaisesRegex(mut.MutationError, 'live oracle probe'):
            context.__exit__(None, None, None)
        self.assertTrue(facts['reaped'])
        self.assertFalse(facts['cleanup'])
        self.assertEqual(mut.CANARY, (self.subject.scratch / 'fixture-canary').read_bytes())
        with self.assertRaises(ChildProcessError):
            os.waitpid(facts['holderPid'], os.WNOHANG)

    def prepare_alias_model(self):
        self.prepare_plain_scratch()
        calls = []
        def mkdir(path):
            path.mkdir(mode=0o700)
            return self.subject._id(path)
        self.subject._mkdir = mkdir
        self.subject._row = lambda path, expected=None: {'path': str(path), 'id': 43, 'device': '7:12'}
        def run(role, *args, **kwargs):
            # This models only mount transport. It never calls a mount utility.
            calls.append(role)
            if role == 'umount':
                self.assertEqual(mut.CANARY, (self.subject.scratch / 'fixture-canary').read_bytes())
                # All filesystem descriptors must be closed before unmount.
                with os.scandir('/proc/self/fd') as entries:
                    for entry in entries:
                        with contextlib.suppress(FileNotFoundError):
                            obj = os.stat(entry.path)
                            self.assertNotEqual((obj.st_dev, obj.st_ino),
                                (self.subject.record['root']['device'], self.subject.record['root']['inode']))
        self.subject._run = run
        return calls

    def test_alias_and_nested_canary_survive_refusal_and_restoration(self):
        for nested in (False, True):
            with self.subTest(nested=nested):
                calls = self.prepare_alias_model()
                with self.subject._alias(nested) as facts:
                    self.assertEqual(mut.CANARY, (self.subject.scratch / 'fixture-canary').read_bytes())
                self.assertEqual(['mount', 'umount'], calls)
                self.assertTrue(facts['cleanup'])
                self.assertEqual(mut.CANARY_SHA, facts['canaryAfterRefusalSha256'])
                self.assertEqual(facts['canaryBeforeSha256'], facts['canaryAfterSha256'])
                self.assertFalse((self.subject.scratch / 'fixture-canary').exists())
                self.subject.scratch.rmdir()

    def test_changed_alias_canary_refuses_unmount_and_preserves_bytes(self):
        calls = self.prepare_alias_model()
        context = self.subject.visible_alias()
        context.__enter__()
        canary = self.subject.scratch / 'fixture-canary'
        canary.chmod(0o600); canary.write_bytes(b'X' * len(mut.CANARY)); canary.chmod(0o400)
        with self.assertRaisesRegex(mut.MutationError, 'canary changed'):
            context.__exit__(None, None, None)
        self.assertEqual(['mount'], calls)
        self.assertEqual(b'X' * len(mut.CANARY), canary.read_bytes())

    def test_no_clobber_rename_preserves_both_files(self):
        target = self.private / 'occupied'
        target.write_bytes(b'alien')
        with self.assertRaises(OSError) as caught:
            mut.rename_noreplace(self.original, target)
        self.assertEqual(errno.EEXIST, caught.exception.errno)
        self.assertEqual(b'original backing bytes', self.original.read_bytes())
        self.assertEqual(b'alien', target.read_bytes())

    def test_backing_replacement_restores_same_inode(self):
        old = self.original.stat().st_ino
        with self.subject.backing_path_replacement() as facts:
            self.assertEqual(mut.CANARY, self.original.read_bytes())
            self.assertNotEqual(old, self.original.stat().st_ino)
            self.assertEqual(old, (self.private / 'fixture-old-image').stat().st_ino)
        self.assertEqual(old, self.original.stat().st_ino)
        self.assertTrue(facts['cleanup'])
        self.assertEqual(facts['canaryBeforeSha256'], facts['canaryAfterSha256'])

    def test_unknown_replacement_is_preserved_with_original(self):
        context = self.subject.backing_path_replacement()
        context.__enter__()
        self.original.rename(self.private / 'owned-replacement-retained')
        self.original.write_bytes(b'alien replacement')
        with self.assertRaises(mut.MutationError):
            context.__exit__(None, None, None)
        self.assertEqual(b'alien replacement', self.original.read_bytes())
        self.assertEqual(b'original backing bytes', (self.private / 'fixture-old-image').read_bytes())

    def test_changed_canary_content_preserves_original_and_replacement(self):
        context = self.subject.backing_path_replacement()
        context.__enter__()
        self.original.chmod(0o600)
        self.original.write_bytes(b'changed')
        with self.assertRaises(mut.MutationError):
            context.__exit__(None, None, None)
        self.assertEqual(b'changed', self.original.read_bytes())
        self.assertTrue((self.private / 'fixture-old-image').exists())

    def test_live_probe_guard_blocks_cleanup_and_preserves_both_inodes(self):
        context = self.subject.backing_path_replacement()
        context.__enter__()
        def refuse():
            raise mut.MutationError('live oracle probe')
        self.subject.before_cleanup = refuse
        with patch.object(mut.os, 'unlink') as unlink, patch.object(mut, 'rename_noreplace') as rename, \
                self.assertRaisesRegex(mut.MutationError, 'live oracle probe'):
            context.__exit__(None, None, None)
        unlink.assert_not_called()
        rename.assert_not_called()
        self.assertEqual(mut.CANARY, self.original.read_bytes())
        self.assertEqual(b'original backing bytes', (self.private / 'fixture-old-image').read_bytes())

    def test_same_size_changed_canary_is_refused_by_bytes(self):
        context = self.subject.backing_path_replacement()
        context.__enter__()
        self.original.chmod(0o600)
        self.original.write_bytes(b'X' * len(mut.CANARY))
        self.original.chmod(0o400)
        with self.assertRaisesRegex(mut.MutationError, 'canary changed'):
            context.__exit__(None, None, None)
        self.assertEqual(b'X' * len(mut.CANARY), self.original.read_bytes())
        self.assertTrue((self.private / 'fixture-old-image').exists())

    def test_replacement_mount_drift_refuses_before_any_unmount(self):
        scratch = self.root / 'scratch'
        scratch.mkdir()
        self.subject.scratch = scratch
        self.subject.record = {'underlying': {'id': 'underlying'}}
        original = {'path': str(scratch), 'id': 42}
        replacement = {'path': str(scratch), 'id': 43}
        calls = []
        self.subject._original_mount = lambda path: original
        self.subject._mkdir = lambda path: {'id': 'empty'}
        self.subject._expect = lambda *args: None
        self.subject._row = lambda path, expected=None: replacement
        self.subject._run = lambda role, *args, **kwargs: calls.append((role, args))
        context = self.subject.mount_replacement()
        context.__enter__()
        def refuse(*args):
            raise mut.MutationError('owned mount changed')
        self.subject._row = refuse
        with self.assertRaisesRegex(mut.MutationError, 'mount changed'):
            context.__exit__(None, None, None)
        self.assertEqual(['mount', 'mount'], [role for role, _ in calls])
        self.assertEqual(mut.CANARY, (scratch / 'fixture-canary').read_bytes())

    def test_replacement_cleanup_removes_only_its_verified_canary_before_empty_check(self):
        for unknown in (False, True):
            with self.subTest(unknown=unknown):
                scratch = self.root / 'scratch'
                scratch.mkdir()
                self.subject.scratch = scratch
                self.subject.record = {'underlying': {'id': 'underlying'}}
                original = {'path': str(scratch), 'id': 42}
                replacement = {'path': str(scratch), 'id': 43}
                calls = []
                self.subject._original_mount = lambda path: original
                self.subject._mkdir = lambda path: {'id': 'empty'}
                self.subject._expect = lambda *args: None
                self.subject._row = lambda path, expected=None: replacement
                self.subject._rmdir = lambda *args: None
                self.subject._teardown_inventory = lambda *args: None
                self.subject._check_teardown_descriptor = lambda *args: None
                self.subject._run = lambda role, *args, **kwargs: calls.append(role)

                def empty(path, row, root, mounts):
                    self.assertEqual(scratch, path)
                    self.assertEqual(replacement, row)
                    self.assertEqual([], list(scratch.iterdir()))
                    calls.append('empty-check')
                self.subject._unmount_empty = empty
                context = self.subject.mount_replacement()
                facts = context.__enter__()
                if unknown:
                    residue = scratch / 'unknown'
                    residue.write_bytes(b'preserve')
                    with self.assertRaisesRegex(mut.MutationError, 'unknown replacement filesystem contents'):
                        context.__exit__(None, None, None)
                    self.assertEqual(['mount', 'mount'], calls)
                    self.assertEqual(mut.CANARY, (scratch / 'fixture-canary').read_bytes())
                    self.assertEqual(b'preserve', residue.read_bytes())
                    residue.unlink()
                    (scratch / 'fixture-canary').unlink()
                else:
                    context.__exit__(None, None, None)
                    self.assertEqual(['mount', 'mount', 'empty-check', 'mount'], calls)
                    self.assertTrue(facts['cleanup'])
                    self.assertEqual(mut.CANARY_SHA, facts['canaryAfterSha256'])
                scratch.rmdir()

    def test_empty_mount_teardown_freezes_and_authenticates_before_unmount(self):
        for fault in (None, 'residue', 'remount-failed', 'inventory-after',
                      'descriptor', 'writable-descriptor', 'inventory-before'):
            with self.subTest(fault=fault):
                scratch = self.root / 'teardown'
                scratch.mkdir()
                residue = scratch / 'unknown'
                root = self.subject._id(scratch)
                row = {'path': str(scratch), 'id': root['mountId'],
                       'device': f"{os.major(root['device'])}:{os.minor(root['device'])}",
                       'root': '/', 'type': 'tmpfs', 'optional': [],
                       'options': ['nodev', 'noexec', 'nosuid', 'rw'], 'superOptions': ['rw']}
                parent = {'path': str(self.root), 'id': 999, 'device': '9:99'}
                frozen = dict(row, options=['nodev', 'noexec', 'nosuid', 'ro'], superOptions=['ro'])
                self.subject.state = {}
                calls = []
                observed = 0

                def inventory(*args):
                    nonlocal observed
                    observed += 1
                    if observed == 1:
                        return [parent, row]
                    if (fault == 'inventory-after' and observed == 2 or
                            fault == 'inventory-before' and observed == 3):
                        return [parent, dict(frozen, id=900)]
                    return [parent, frozen]

                def command(role, *args, pass_fds=()):
                    calls.append(role)
                    self.assertEqual((99,), pass_fds)
                    if role == 'mount':
                        self.assertIn('remount,nodev,noexec,nosuid,ro', args)
                        if fault == 'remount-failed':
                            raise mut.MutationError('remount failed')
                        if fault == 'residue':
                            residue.write_bytes(b'preserve')
                    else:
                        self.assertEqual(3, observed)

                self.subject._run = command
                self.fake.current_inventory = inventory
                descriptor_identity = self.fake.fd_identity
                self.fake.fd_identity = lambda fd: dict(descriptor_identity(fd),
                    mountId=900 if fault == 'descriptor' else root['mountId'])
                try:
                    with patch.object(mut, 'ROOT', self.root), patch.object(mut.os, 'fstatvfs',
                            return_value=types.SimpleNamespace(f_flag=0 if fault == 'writable-descriptor' else os.ST_RDONLY)):
                        if fault is None:
                            self.subject._unmount_empty(scratch, row, root, {str(scratch): row['id']}, pass_fds=(99,))
                            self.assertEqual(['mount', 'umount'], calls)
                        else:
                            with self.assertRaises(mut.MutationError):
                                self.subject._unmount_empty(scratch, row, root, {str(scratch): row['id']}, pass_fds=(99,))
                            self.assertEqual(['mount'], calls)
                            if fault == 'residue':
                                self.assertEqual(b'preserve', residue.read_bytes())
                finally:
                    self.fake.fd_identity = descriptor_identity
                    if residue.exists():
                        residue.unlink()
                    scratch.rmdir()

    def test_companion_is_retained_bound_without_detach_or_unlink(self):
        self.subject.state.update(loop={'path': '/dev/loop12', 'rdev': os.makedev(7, 12)}, owner={})
        self.fake.loop_identity = lambda *args: self.subject.state['loop']
        self.subject._run = lambda *args, **kwargs: b'/dev/loop11\n'
        real_open = os.open
        def fake_open(path, flags, *args, **kwargs):
            return real_open(self.original if path == '/dev/loop11' else path, flags, *args, **kwargs)
        def observed(*args):
            image = self.subject._id(self.private / 'fixture-companion-image')
            return {'node': {'rdev': os.makedev(7, 11)}, 'backingDevice': image['device'],
                    'backingInode': image['inode'], 'sizeLimit': 4096, 'flags': 0}
        with patch.object(mut.os, 'open', fake_open), patch.object(mut, 'companion_identity', observed), \
                patch.object(mut.fcntl, 'ioctl', side_effect=AssertionError('no detach ioctl')):
            with self.subject.unrelated_loop() as facts:
                self.assertEqual(4096, (self.private / 'fixture-companion-image').stat().st_size)
        self.assertTrue(facts['cleanup'])
        self.assertTrue(facts['companionReserved'])
        self.assertEqual(4096, (self.private / 'fixture-companion-image').stat().st_size)

    def test_preexisting_saved_path_refuses_before_mutation(self):
        saved = self.private / 'fixture-old-image'
        saved.symlink_to('missing')
        with self.assertRaises(mut.MutationError):
            with self.subject.backing_path_replacement():
                self.fail('must refuse')
        self.assertTrue(saved.is_symlink())
        self.assertEqual(b'original backing bytes', self.original.read_bytes())

    def test_canary_fifo_replacement_refuses_without_blocking_or_deleting(self):
        directory = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY)
        fd, identity = self.subject._canary(directory)
        try:
            (self.private / 'fixture-canary').rename(self.private / 'retained-canary')
            os.mkfifo(self.private / 'fixture-canary')
            with self.assertRaises(mut.MutationError):
                self.subject._check_canary(directory, fd, identity)
            self.assertTrue((self.private / 'fixture-canary').exists())
        finally:
            os.close(fd); os.close(directory)

    def test_rmdir_unknown_population_does_not_delete_it(self):
        path = self.private / 'directory'
        path.mkdir()
        ident = self.subject._id(path)
        (path / 'alien').write_bytes(b'kept')
        with self.assertRaises(OSError):
            self.subject._rmdir(path, ident)
        self.assertEqual(b'kept', (path / 'alien').read_bytes())


class PhysicalContractTests(unittest.TestCase):
    def test_nonroot_constructor_refuses_before_any_probe(self):
        with patch.object(mut.os, 'geteuid', return_value=65534), self.assertRaises(mut.MutationError):
            mut.Mutations(None, None, None)

    def test_companion_observer_rejects_wrong_binding_parameters(self):
        obj = {'kind': 'block', 'rdev': os.makedev(7, 11), 'uid': 0}
        fake = types.SimpleNamespace(fd_identity=lambda fd: obj)
        def ioctl_for(values, size=4096):
            def ioctl(fd, command, buffer, mutate=True):
                if command == 0x4C05:
                    struct.pack_into('=QQQQQIIII', buffer, 0, *values)
                else:
                    struct.pack_into('=Q', buffer, 0, size)
            return ioctl
        valid = [1, 2, 0, 0, 4096, 11, 0, 0, 0]
        with patch.object(mut.fcntl, 'ioctl', ioctl_for(valid)):
            observed = mut.companion_identity(fake, 10, '/dev/loop11')
        self.assertEqual(4096, observed['sizeLimit'])
        for index, value in ((3, 512), (4, 67108864), (5, 12), (6, 1), (7, 1), (8, 4)):
            changed = valid.copy(); changed[index] = value
            with self.subTest(index=index), patch.object(mut.fcntl, 'ioctl', ioctl_for(changed)), self.assertRaises(mut.MutationError):
                mut.companion_identity(fake, 10, '/dev/loop11')
        with patch.object(mut.fcntl, 'ioctl', ioctl_for(valid, 8192)), self.assertRaises(mut.MutationError):
            mut.companion_identity(fake, 10, '/dev/loop11')

    def test_stacked_and_descendant_mounts_are_rejected(self):
        subject = object.__new__(mut.Mutations)
        root = {'path': '/fixed', 'id': 42}
        for rows in ([root, root], [root, {'path': '/fixed/child', 'id': 43}], []):
            subject.core = types.SimpleNamespace(mount_table=lambda: rows)
            with self.subTest(rows=rows), self.assertRaises(mut.MutationError):
                subject._row('/fixed')

    def test_exact_mount_change_refuses(self):
        subject = object.__new__(mut.Mutations)
        subject.core = types.SimpleNamespace(mount_table=lambda: [{'path': '/fixed', 'id': 43}])
        with self.assertRaises(mut.MutationError):
            subject._row('/fixed', {'path': '/fixed', 'id': 42})

    def test_runner_only_supports_closed_fixed_tools(self):
        subject = object.__new__(mut.Mutations)
        calls = []
        subject.runner = lambda argv, **kwargs: calls.append((argv, kwargs)) or b''
        subject._run('umount', '--no-canonicalize', '/fixed')
        self.assertEqual('/usr/bin/umount', calls[0][0][0])
        with self.assertRaises(mut.MutationError):
            subject._run('foreign', 'command')
        self.assertEqual(1, len(calls))

    def test_final_cleanup_requires_current_state_and_inactive_custodian_under_lock(self):
        subject = object.__new__(mut.Mutations)
        subject.state = {'phase': 'PUBLISHED', 'sequence': 7}
        subject.before_cleanup = lambda: None
        events = []
        @contextlib.contextmanager
        def opened():
            events.append('lock')
            yield types.SimpleNamespace(load=lambda: subject.state, lock=11)
            events.append('unlock')
        subject.core = types.SimpleNamespace(opened_store=opened,
            inactive_snapshot=lambda store, state: events.append('inactive'))
        subject._fence_and_unmount = lambda fd: events.append(('fence', fd)) or {'cleanup': True}
        self.assertEqual({'cleanup': True}, subject.fence_and_unmount())
        self.assertEqual(['lock', 'inactive', ('fence', 11), 'unlock'], events)

    def test_candidate_wrapper_refuses_wrong_phase_without_mutation(self):
        subject = object.__new__(mut.Mutations)
        subject.state = {'phase': 'PUBLISHED'}
        subject.mount_replacement = lambda: self.fail('must not start mutation')
        with self.assertRaises(mut.MutationError):
            subject.candidate_intent_replacement()

    def test_final_unmount_inherits_only_parent_filesystem_broker_lock(self):
        subject = object.__new__(mut.Mutations)
        subject.gate = Path('/fixed/gate')
        subject.scratch = subject.gate / 'scratch'
        subject.state = {'loop': {'path': '/dev/loop12'}, 'owner': {}, 'image': {'id': 'image'}}
        gate = {'device': 7, 'inode': 12, 'mountId': 5, 'kind': 'directory', 'uid': 0, 'gid': 0, 'mode': 0}
        published = dict(gate, mode=0o711)
        subject.record = {'gate': gate, 'root': {'id': 'root'}, 'underlying': {'id': 'underlying'}}
        events = []
        row = {'id': 42, 'device': '7:12'}
        subject.core = types.SimpleNamespace(
            loop_identity=lambda *args: subject.state['loop'],
            current_inventory=lambda *args: None,
            fd_identity=lambda fd: gate if 'fence' in events else published,
            mount_table=lambda: [])
        subject._expect = lambda *args: None
        subject._id = lambda path: published
        subject._original_mount = lambda path: row
        subject._row = lambda *args: row
        def unmount_empty(path, mount, root, mounts, *, pass_fds=()):
            self.assertEqual(['fence', 'fsync', 'close-gate'], events)
            self.assertEqual(subject.scratch, path)
            self.assertEqual(row, mount)
            self.assertEqual(subject.record['root'], root)
            self.assertEqual({str(subject.scratch): row['id']}, mounts)
            self.assertEqual((99,), pass_fds)
            self.assertNotIn(77, pass_fds)
            events.append('umount')
        subject._unmount_empty = unmount_empty
        with patch.object(mut.os, 'open', return_value=77), \
                patch.object(mut.os, 'fchmod', side_effect=lambda *args: events.append('fence')), \
                patch.object(mut.os, 'fsync', side_effect=lambda *args: events.append('fsync')), \
                patch.object(mut.os, 'close', side_effect=lambda fd: events.append('close-gate')):
            facts = subject._fence_and_unmount(99)
        self.assertEqual(['fence', 'fsync', 'close-gate', 'umount'], events)
        self.assertEqual('RESERVED_UNMOUNTED', facts['disposition'])

    def test_final_fence_refuses_changed_loop_before_chmod_or_command(self):
        subject = object.__new__(mut.Mutations)
        subject.state = {'loop': {'path': '/dev/loop11'}, 'owner': {}}
        subject.core = types.SimpleNamespace(loop_identity=lambda *args: {'path': '/dev/loop12'})
        with patch.object(mut.os, 'fchmod') as chmod, self.assertRaises(mut.MutationError):
            subject._fence_and_unmount(99)
        chmod.assert_not_called()


if __name__ == '__main__':
    unittest.main()
