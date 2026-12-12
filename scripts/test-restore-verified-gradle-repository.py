#!/usr/bin/env python3
"""Artifact provenance and bounded extraction controls for the Gradle repository."""

import hashlib
import io
import stat
import tempfile
import unittest
import urllib.error
import zipfile
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


SCRIPT = Path(__file__).with_name("restore-verified-gradle-repository.py")
SPEC = spec_from_file_location("restore_verified_gradle_repository", SCRIPT)
RESTORE = module_from_spec(SPEC)
SPEC.loader.exec_module(RESTORE)
SOURCE = "a" * 40
DIGEST = "b" * 64
NAME = "gradle-verified-default-v2-test"


def artifact(**change):
    return {"id": 10, "name": NAME, "size_in_bytes": 42, "digest": f"sha256:{DIGEST}", "expired": False,
            "workflow_run": {"id": 20, "repository_id": 30, "head_repository_id": 30,
                             "head_branch": "master", "head_sha": SOURCE}, **change}


def run(**change):
    return {"id": 20, "workflow_id": 40, "event": "push", "status": "completed", "conclusion": "success",
            "head_branch": "master", "head_sha": SOURCE, "repository": {"id": 30},
            "head_repository": {"id": 30}, **change}


class SourceTests(unittest.TestCase):
    def test_selects_only_committed_default_branch_workflow_archive(self):
        self.assertEqual(RESTORE.select([artifact()], 30, "master", 40, NAME, lambda _: run()),
                         (10, 20, SOURCE, 42, DIGEST))
        for changes in ({"name": "other"}, {"expired": True}, {"workflow_run": None}):
            with self.subTest(changes=changes):
                self.assertIsNone(RESTORE.select([artifact(**changes)], 30, "master", 40, NAME,
                                                lambda _: self.fail("unrelated artifact reached run lookup")))

    def test_refuses_wrong_event_source_workflow_or_conclusion(self):
        for changes in ({"event": "pull_request"}, {"event": "workflow_dispatch"}, {"head_branch": "review"},
                        {"head_repository": {"id": 31}}, {"repository": {"id": 31}}, {"workflow_id": 41},
                        {"head_sha": "c" * 40}, {"status": "in_progress"}, {"conclusion": "failure"}):
            with self.subTest(changes=changes):
                self.assertIsNone(RESTORE.select([artifact()], 30, "master", 40, NAME, lambda _: run(**changes)))

    def test_authorized_producer_without_a_valid_digest_is_a_failure(self):
        for changes in ({"digest": None}, {"digest": "sha1:34"}, {"size_in_bytes": RESTORE.MAX_ARCHIVE + 1}):
            with self.subTest(changes=changes), self.assertRaises(RESTORE.Refused):
                RESTORE.select([artifact(**changes)], 30, "master", 40, NAME, lambda _: run())


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        RESTORE.BUILD.mkdir(exist_ok=True)
        context = tempfile.TemporaryDirectory(dir=RESTORE.BUILD)
        self.addCleanup(context.cleanup)
        self.root = Path(context.name)

    def test_download_auth_stays_on_the_api_origin_and_checks_the_archive(self):
        class Opener:
            def open(self, resource, *, timeout):
                self_calls.append((resource, timeout))
                if isinstance(resource, str):
                    return io.BytesIO(b"zip bytes")
                raise urllib.error.HTTPError(resource.full_url, 302, "Found",
                                             {"Location": "https://storage.invalid/repository.zip"}, io.BytesIO())

        archive = self.root / "repository.zip"
        self_calls = []
        RESTORE.download(Opener(), "/repos/example/repo/actions/artifacts/10/zip", "test-token", archive, 9,
                         hashlib.sha256(b"zip bytes").hexdigest())
        self.assertEqual(archive.read_bytes(), b"zip bytes")
        api, storage = (resource for resource, _ in self_calls)
        self.assertEqual(api.get_header("Authorization"), "Bearer test-token")
        self.assertEqual(storage, "https://storage.invalid/repository.zip")
        with self.assertRaisesRegex(RESTORE.Refused, "differ"):
            RESTORE.download(Opener(), "/repos/example/repo/actions/artifacts/10/zip", "test-token",
                             self.root / "bad.zip", 9, DIGEST)

    def test_extracts_regular_entries_and_refuses_escape_and_link(self):
        archive = self.root / "repository.zip"
        destination = self.root / "validated"
        with zipfile.ZipFile(archive, "w") as payload:
            payload.writestr("group/name/version/metadata.pom", "pinned metadata")
        RESTORE.extract(archive, destination)
        self.assertEqual((destination / "group/name/version/metadata.pom").read_text(), "pinned metadata")
        for name, mode in (("../outside", stat.S_IFREG), ("/absolute", stat.S_IFREG),
                           ("module//artifact", stat.S_IFREG), ("module\\artifact", stat.S_IFREG),
                           ("dependency-link", stat.S_IFLNK)):
            with self.subTest(name=name):
                member = zipfile.ZipInfo(name)
                member.create_system = 3
                member.external_attr = mode << 16
                with zipfile.ZipFile(archive, "w") as payload:
                    payload.writestr(member, "path")
                with self.assertRaises(RESTORE.Refused):
                    RESTORE.extract(archive, destination)
        self.assertFalse((self.root / "outside").exists())


if __name__ == "__main__":
    unittest.main()
