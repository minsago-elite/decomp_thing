import contextlib
from copy import deepcopy
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "call_pair_replay_inventory", ROOT / "benchmarks/call-pairs/replay/verify_inventory.py"
)
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)


class ReplayInventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = replay.load_inventory()
        cls.documents, cls.blobs, _ = replay.verify_files(ROOT, cls.inventory)
        cls.by_role = {row["role"]: row for row in cls.inventory["files"]}

    def test_pinned_checkout_accepts_the_required_producer(self):
        history = replay.verify_history(ROOT, self.documents, self.blobs)
        self.assertEqual(history["machine"], [])
        # On the shallow CI checkout, study and external may be absent. The CLI
        # contract for that case is exercised with a real object database below.
        for name, source in (
            ("study", replay.STUDY),
            ("external", self.documents.get("external-call-evidence", {}).get("source")),
        ):
            if source is not None and history[name]:
                with self.subTest(capture=name):
                    self.assertIn(source["commit"], history[name][0])

    def test_rejects_digest_mismatch_and_same_length_changed_bytes(self):
        row = dict(self.by_role["machine-call-request"], sha256="0" * 64)
        with self.assertRaisesRegex(replay.InventoryError, "SHA-256 differs"):
            replay.read_file(ROOT, row)
        row = self.by_role["machine-call-request"]
        with patch.object(Path, "open", return_value=io.BytesIO(b"X" * row["bytes"])):
            with self.assertRaisesRegex(replay.InventoryError, "SHA-256 differs"):
                replay.read_file(ROOT, row)

    def test_rejects_changed_decoded_report_digest(self):
        row = self.by_role["machine-call-report"]
        stored = replay.read_file(ROOT, row)
        with self.assertRaisesRegex(replay.InventoryError, "SHA-256 differs.*decoded"):
            replay.decode_gzip(stored, dict(row["decoded"], sha256="0" * 64), row["path"])

    def test_rejects_duplicate_and_unsafe_paths(self):
        altered = deepcopy(self.inventory)
        altered["files"][1]["path"] = altered["files"][0]["path"]
        with self.assertRaisesRegex(replay.InventoryError, "duplicate inventory path"):
            replay.validate_inventory(altered)
        for path in ("/tmp/evidence", "../a", "a/../b", "a/./b", "a//b", "a\\b", "x/.git/y"):
            with self.subTest(path=path):
                altered["files"][1]["path"] = path
                with self.assertRaisesRegex(replay.InventoryError, "^unsafe inventory path$"):
                    replay.validate_inventory(altered)

    def test_rejects_substitution_of_other_stripped_model(self):
        historical = self.by_role["historical-score-model"]
        selected = self.by_role["selected-model"]
        historical_bytes = replay.read_file(ROOT, historical)
        self.assertNotEqual(selected["decoded"]["sha256"], historical["sha256"])
        with patch.object(Path, "open", return_value=io.BytesIO(historical_bytes)):
            with self.assertRaisesRegex(replay.InventoryError, "byte count differs.*model"):
                replay.read_file(ROOT, selected)
        altered = deepcopy(self.inventory)
        for row in altered["files"]:
            if row["role"] == "selected-model":
                row["decoded"] = {"bytes": historical["bytes"], "sha256": historical["sha256"]}
        with self.assertRaisesRegex(replay.InventoryError, "pinned v1 commitments"):
            replay.validate_inventory(altered)

    def test_rejects_unsupported_redistribution_claims(self):
        altered = deepcopy(self.inventory)
        altered["redistribution"] = "permitted"
        with self.assertRaisesRegex(replay.InventoryError, "unsupported redistribution claim"):
            replay.validate_inventory(altered)
        altered = deepcopy(self.inventory)
        altered["files"][0]["license"] = "MIT"
        with self.assertRaisesRegex(replay.InventoryError, "unsupported file inventory fields"):
            replay.validate_inventory(altered)

    def test_absent_external_payloads_are_optional(self):
        exists = replay.os.path.lexists
        with patch.object(replay.os.path, "lexists", side_effect=lambda path: (
            "external-call-component-v1" not in path.parts and exists(path)
        )):
            documents, _, missing = replay.verify_files(ROOT, self.inventory)
        self.assertNotIn("external-call-evidence", documents)
        self.assertEqual(missing, [
            row["path"] for row in self.inventory["files"] if row["origin"] == "external-call-capture"
        ])


class ReplayHistoryTest(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(fixture.cleanup)
        self.repo = Path(fixture.name)
        self.git("init", "--quiet", "--template=", "--object-format=sha1")

    def git(self, *args, data=None):
        result = replay.git(self.repo, *args, data=data)
        self.assertEqual(result.returncode, 0, "test Git fixture command failed")
        return result.stdout.decode("ascii").strip()

    def commit(self, tree):
        return self.git(
            "-c", "user.name=Inventory Test", "-c", "user.email=inventory@example.invalid",
            "commit-tree", tree, data=b"object availability fixture\n",
        )

    def test_missing_commit_tree_subtree_and_source_blob_are_distinct(self):
        missing = "1" * 40
        self.assertEqual(
            replay.history_gaps(self.repo, {"commit": missing, "tree": missing}, []),
            [f"commit {missing} is unavailable (expected tree {missing})"],
        )
        # hash-object can store a commit whose declared tree is unavailable.
        commit_bytes = (f"tree {missing}\nauthor Test <test@example.invalid> 1 +0000\n"
                        "committer Test <test@example.invalid> 1 +0000\n\nfixture\n").encode()
        commit = self.git("hash-object", "-w", "-t", "commit", "--stdin", data=commit_bytes)
        self.assertEqual(
            replay.history_gaps(self.repo, {"commit": commit, "tree": missing}, []),
            [f"root tree {missing} for commit {commit} is unavailable"],
        )
        cases = (
            ("040000 tree", "nested", f"subtree {missing} for commit {{commit}} is unavailable"),
            ("100644 blob", "source", f"blob {missing} at source in commit {{commit}} is unavailable"),
        )
        for kind, path, expected in cases:
            with self.subTest(kind=kind):
                tree = self.git("mktree", "--missing", data=f"{kind} {missing}\t{path}\n".encode())
                commit = self.commit(tree)
                self.assertEqual(
                    replay.history_gaps(self.repo, {"commit": commit, "tree": tree}, [path]),
                    [expected.format(commit=commit)],
                )

    def test_rejects_incorrect_source_tree_even_if_both_trees_exist(self):
        other_tree = self.git("mktree", data=b"")
        blob = self.git("hash-object", "-w", "--stdin", data=b"fixture")
        tree = self.git("mktree", data=f"100644 blob {blob}\tsource\n".encode())
        commit = self.commit(tree)
        with self.assertRaisesRegex(replay.InventoryError, f"has tree {tree}, expected {other_tree}"):
            replay.history_gaps(self.repo, {"commit": commit, "tree": other_tree}, ["source"])

    def test_shallow_history_can_supply_only_the_small_case(self):
        payload = b"fixture"
        blob = self.git("hash-object", "-w", "--stdin", data=payload)
        tree = self.git("mktree", data=f"100644 blob {blob}\t.gitmodules\n".encode())
        machine_commit = self.commit(tree)
        (self.repo / ".git/shallow").write_text(machine_commit + "\n")
        optional_commit = "2" * 40
        documents = {
            "machine-call-evidence": {
                "source": {"commit": machine_commit, "tree": tree, "files": []},
                "inputs": {}, "payloads": {},
            },
            "external-call-evidence": {
                "source": {"commit": optional_commit, "tree": tree, "files": []},
                "inputs": {}, "sourceEvidence": {"path": "machine/evidence.json"},
            },
        }
        for args, expected in (
            ([], 0), (["--require-study-history"], 1), (["--require-external-history"], 1),
        ):
            with self.subTest(args=args), patch.object(replay, "ROOT", self.repo), patch.object(
                replay, "verify_files", return_value=(documents, {".gitmodules": blob}, [])
            ), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(replay.main(args), expected)
                for detail in ("study Git objects: unavailable", replay.STUDY["commit"],
                               "machine Git objects: available", "external Git objects: unavailable",
                               optional_commit, "Redistribution: unresolved"):
                    self.assertIn(detail, output.getvalue())
        # Remove the only expected producer by giving the same fixture an
        # unavailable commit ID. The default small case must now fail.
        documents["machine-call-evidence"]["source"]["commit"] = "3" * 40
        with patch.object(replay, "ROOT", self.repo), patch.object(
            replay, "verify_files", return_value=(documents, {".gitmodules": blob}, [])
        ), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(replay.main([]), 1)
        self.assertIn("machine Git objects: unavailable", output.getvalue())

    def test_git_probes_disable_lazy_fetch_and_transports(self):
        with patch.object(replay.subprocess, "run") as run:
            replay.git(self.repo, "cat-file", "-t", "1" * 40)
        self.assertEqual(run.call_args.kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(run.call_args.kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")


if __name__ == "__main__":
    unittest.main()
