from __future__ import annotations

import gzip
import hashlib
import io
import json
import lzma
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from oracle.call_pairs.screen import audit, enumerate as screen, inputs
from oracle.call_pairs.screen.__main__ import replay, verified_indexes


D = "a" * 64
A = "b" * 64
B = "c" * 64
Q = {"groups": [{"id": "authored", "source_name_patterns": ["native"]}],
     "rules": ["Defer component disposition."]}


def source(name, version="1:2.0-1", *, parts=None):
    if parts is None:
        parts = [(A, 32, f"{name}.orig.tar.xz")]
    files = [(D.upper(), 50, f"{name}.dsc"), *parts]
    return (
        f"Package: {name}\nVersion: {version}\nDirectory: pool/main/{name}\n"
        "Checksums-Sha256:\n"
        + "".join(f" {digest} {size} {filename}\n" for digest, size, filename in files)
        + "\n"
    )


def binary(name, version="1:2.0-1", *, declaration=None, arch="amd64"):
    return (
        f"Package: {name}\nArchitecture: {arch}\nVersion: {version}\n"
        + (f"Source: {declaration}\n" if declaration is not None else "")
        + f"Section: utils\nFilename: pool/main/{name}_{version}_{arch}.deb\nSize: 50\nSHA256: {B}\n\n"
    )


def fixture(sources, binaries, source_paths, programs):
    return {
        inputs.SOURCES: lzma.compress("".join(sources).encode()),
        inputs.PACKAGES: lzma.compress("".join(binaries).encode()),
        inputs.SOURCE_CONTENTS: gzip.compress("".join(source_paths).encode(), mtime=0),
        inputs.BINARY_CONTENTS: gzip.compress("".join(programs).encode(), mtime=0),
    }


def execute(data):
    streams = {key: io.BytesIO(value) for key, value in data.items()}
    result = io.BytesIO()
    screen.enumerate_rows(streams, {}, Q, [], result)
    return result.getvalue()


def rows(ledger, kind):
    return [row for line in ledger.splitlines() if (row := json.loads(line))["type"] == kind]


class EnumerationTests(unittest.TestCase):
    def test_rebuilds_implicit_joins_and_unresolved_versions(self):
        data = fixture(
            [source("plain"), source("named"), source("rebuilt"), source("orphan"),
             source("stale"), source("stale", "1:2.0-2"),
             source("collision"), source("collision", parts=[(B, 29, "different.tar.gz")])],
            [binary("plain"), binary("other", declaration="named"),
             binary("rebuilt", "1:2.0-1+b7", declaration="rebuilt (1:2.0-1)"),
             binary("orphan", "1:2.0-1+b1"), binary("mismatch", "1:2.0-9", declaration="stale"),
             binary("stale", declaration="stale (1:2.0-1)"), binary("collision"),
             binary("bad", declaration="named (> 2)")],
            [f"hello.c\t{name}\n" for name in ("plain", "named", "rebuilt", "orphan", "stale", "collision")],
            [f"usr/bin/{name}     utils/{name}\n"
             for name in ("plain", "other", "rebuilt", "orphan", "mismatch", "stale", "collision", "bad")],
        )
        ledger = execute(data)
        binaries = {row["name"]: row for row in rows(ledger, "binary")}
        self.assertEqual(binaries["plain"]["source_join_kind"], "implicit_name_and_version")
        self.assertEqual(binaries["other"]["source_join_kind"], "implicit_version")
        self.assertEqual(binaries["rebuilt"]["source_join_kind"], "explicit_version")
        self.assertEqual(binaries["rebuilt"]["source_version"], "1:2.0-1")
        self.assertTrue(binaries["rebuilt"]["binary_only_rebuild"])
        self.assertEqual(binaries["orphan"]["source_join"], "missing_source_version")
        self.assertEqual(binaries["mismatch"]["source_join"], "missing_source_version")
        self.assertEqual(binaries["collision"]["source_join"], "ambiguous_source")
        self.assertEqual(len(binaries["collision"]["source_rows"]), 2)
        self.assertEqual(binaries["bad"]["source_join"], "malformed_source")
        self.assertEqual(binaries["stale"]["source_join"], "resolved")
        stale = [row for row in rows(ledger, "source") if row["name"] == "stale"]
        self.assertTrue(all("ambiguous_source_contents_version" in row["reasons"] for row in stale))
        observed = {row["name"] for row in rows(ledger, "source") if row["screen_candidate"]}
        self.assertEqual(observed, {"plain", "named", "rebuilt"})
        self.assertEqual(len(rows(ledger, "source")), 8)
        self.assertEqual(audit.compare({key: io.BytesIO(value) for key, value in data.items()},
                                       io.BytesIO(ledger))["candidate_counts"], {"C": 3, "C++": 0})

    def test_contents_attribution_uses_amd64_and_retains_unresolved_claims(self):
        data = fixture(
            [source(name) for name in ("multi", "common", "plain", "nested")],
            [binary("multi"), binary("multi", "1:2.0-2"), binary("common", arch="all"),
             binary("plain"), binary("nested")],
            ["small.c\tmulti,common,plain,nested\n", "orphan.cc\tmissing\n", "broken line\n"],
            ["usr/bin/tool  utils/multi,utils/common,utils/unknown\n",
             "usr/bin-nonprogram/tool utils/plain\n", "bin/tool utils/plain\n",
             "/usr/bin/tools/has spaces  utils/nested\n", "usr/bin/../sbin/tool  utils/plain\n"],
        )
        ledger = execute(data)
        binaries = rows(ledger, "binary")
        self.assertEqual([row["contents_join"] for row in binaries if row["name"] == "multi"],
                         ["ambiguous_binary_name", "ambiguous_binary_name"])
        self.assertEqual(next(row for row in binaries if row["name"] == "common")["source_join"],
                         "non_amd64")
        claims = {row["name"]: row for row in rows(ledger, "binary_contents")}
        self.assertEqual(claims["unknown"]["status"], "missing_binary_name")
        self.assertEqual(claims["nested"]["claims"][0]["path"], "/usr/bin/tools/has spaces")
        counts, = rows(ledger, "counts")
        self.assertEqual(counts["binary_contents"]["unparsed_rows"], 1)
        self.assertEqual(counts["source_contents"]["unparsed_rows"], 1)
        self.assertEqual(counts["unknown_source_contents_names"], {"missing": 1})
        self.assertEqual(counts["screen_candidates"], {"C": 1, "C++": 0})
        audit.compare({key: io.BytesIO(value) for key, value in data.items()}, io.BytesIO(ledger))

    def test_native_limit_distinct_components_and_language(self):
        native_parts = [(A, screen.LIMIT, "native.tar.xz"), (A.upper(), screen.LIMIT, "native.tar.xz"),
                        (A, screen.LIMIT, "native-copy.tar.xz"), (B, 1, "native.tar.xz.asc")]
        sources = [source("native", parts=native_parts),
                   source("over", parts=[(A, screen.LIMIT, "upstream.tar.gz"), (B, 1, "patch.diff.gz")]),
                   source("zero"), source("tie"), source("tie"),
                   source("conflict", parts=[(A, 3, "conflict.tar.gz"), (B, 5, "conflict.tar.gz")])]
        binaries = [binary(name) for name in ("native", "over", "zero", "tie", "conflict")]
        source_paths = [
            ".C\tnative\n", ".C\tnative\n", "two.c\tnative\n", "debian/tests/a.c\tnative,zero\n",
            "upper.CPP\tzero\n", "main.c\tover,conflict,tie\n",
            "with spaces.cc\ttie\n", "another.cxx\ttie\n", "last.cpp\ttie\n",
        ]
        program_paths = [f"usr/bin/{name}  utils/{name}\n" for name in ("native", "over", "zero", "tie", "conflict")]
        data = fixture(sources, binaries, source_paths, program_paths)
        ledger = execute(data)
        articles = {row["name"]: row for row in rows(ledger, "source")}
        native = articles["native"]
        paths = next(row for row in rows(ledger, "source_contents") if row["name"] == "native")
        self.assertEqual((paths["c"], paths["cpp"]), (1, 1))
        self.assertTrue(native["screen_candidate"])
        self.assertEqual(native["provisional_language"], "C++")
        self.assertEqual(native["compressed_bytes"], screen.LIMIT)
        self.assertEqual(native["components"][0]["files"][1]["occurrences"], 2)
        self.assertEqual(native["descriptors"][0]["sha256"], D)
        self.assertEqual(native["quarantine_exposure"], "name_indication")
        self.assertIsNone(native["component_disposition"])
        self.assertEqual(articles["over"]["reasons"], ["compressed_size_over_limit"])
        self.assertEqual(articles["zero"]["reasons"], ["no_qualifying_source_paths"])
        self.assertIsNone(articles["zero"]["provisional_language"])
        self.assertEqual(articles["conflict"]["reasons"], ["conflicting_source_component"])
        self.assertEqual(articles["tie"]["occurrences"], 2)
        counts, = rows(ledger, "counts")
        self.assertEqual(counts["screen_candidates"], {"C": 0, "C++": 2})
        self.assertEqual(counts["source_paragraphs"], 6)
        self.assertEqual(counts["source_rows"], 5)
        self.assertEqual(counts["excluded_source_rows"], 3)
        self.assertEqual(ledger, execute(fixture(*(list(reversed(group)) for group in
                                                  (sources, binaries, source_paths, program_paths)))))
        audit.compare({key: io.BytesIO(value) for key, value in data.items()}, io.BytesIO(ledger))
        tampered = ledger.replace(
            b'"provisional_language":"C++","quarantine_exposure":"name_indication"',
            b'"provisional_language":"C","quarantine_exposure":"name_indication"',
        )
        self.assertNotEqual(tampered, ledger)
        with self.assertRaisesRegex(ValueError, "changed language"):
            audit.compare({key: io.BytesIO(value) for key, value in data.items()}, io.BytesIO(tampered))

    def test_distinct_descriptor_names_are_ambiguous_even_with_the_same_digest(self):
        data = fixture(
            [source("demo", parts=[(D, 50, "second.dsc"), (A, 32, "demo.tar.xz")])],
            [binary("demo")], ["main.c\tdemo\n"], ["usr/bin/demo utils/demo\n"],
        )
        ledger = execute(data)
        entry, = rows(ledger, "source")
        self.assertIn("ambiguous_descriptor", entry["reasons"])
        self.assertFalse(entry["screen_candidate"])
        audit.compare({key: io.BytesIO(value) for key, value in data.items()}, io.BytesIO(ledger))

    def test_independent_audit_rejects_equal_count_id_substitution(self):
        data = fixture([source("demo")], [binary("demo")], ["a.c\tdemo\n"], ["usr/bin/demo utils/demo\n"])
        ledger = execute(data)
        lines = []
        for line in ledger.splitlines():
            row = json.loads(line)
            if row["type"] == "source":
                row["name"] = "substitution"
                row["entry_id"] = screen.entry_id("substitution", row["version"], D)
            lines.append(screen.encoded(row))
        with self.assertRaisesRegex(ValueError, "1 missing, 1 added"):
            audit.compare({key: io.BytesIO(value) for key, value in data.items()}, io.BytesIO(b"".join(lines)))


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        project = inputs.PROFILE_ROOT.parents[3]
        scratch = project / "build/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_registration_matches_registered_document(self):
        profile = inputs.profile()
        text = (inputs.PROFILE_ROOT.parents[3] / "docs/decisions/call-pair-corpus-v1.md").read_text()
        for path, pin in profile["indexes"].items():
            self.assertIn(f'| `{path}` | {pin["bytes"]:,} | `{pin["sha256"]}` |', text)
        self.assertIn(profile["inrelease"]["sha256"], text)
        self.assertIn(profile["snapshot"] + "/InRelease", text)

    def test_changed_missing_and_swapped_indexes_publish_nothing(self):
        left = self.root / "left"
        right = self.root / "right"
        left.write_bytes(b"aaaa")
        right.write_bytes(b"bbbb")
        pins = {"indexes": {path.name: {"bytes": 4, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                             for path in (left, right)}}
        output = self.root / "ledger"
        with patch("oracle.call_pairs.screen.__main__.authenticate_release", return_value=[]):
            with verified_indexes(self.root, pins, self.root) as (streams, _):
                self.assertEqual(streams["left"].read(), b"aaaa")
            for payload in (b"aaab", b"bbbb", b"aa"):
                left.write_bytes(payload)
                with self.assertRaisesRegex(ValueError, "differs from registration"):
                    replay(self.root, pins, Q, self.root, output)
                self.assertFalse(output.exists())
            left.unlink()
            with self.assertRaises(FileNotFoundError):
                replay(self.root, pins, Q, self.root, output)
            self.assertFalse(output.exists())

    def test_acquisition_falls_back_after_timeout_and_wrong_bytes(self):
        destination = self.root / "fixture"
        payload = b"registered input"
        pin = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        urls = ["https://first.test", "https://second.test", "https://third.test"]
        attempted = []

        def retrieve(args, timeout):
            url = args[-1]
            attempted.append(url)
            if url == urls[0]:
                raise inputs.subprocess.TimeoutExpired(args, timeout)
            output = Path(args[args.index("--output") + 1])
            output.write_bytes(b"z" * len(payload) if url == urls[1] else payload)
            return inputs.subprocess.CompletedProcess(args, 0)

        with patch.object(inputs.subprocess, "run", side_effect=retrieve), redirect_stdout(io.StringIO()):
            inputs.fetch(destination, pin, urls)
        self.assertEqual(attempted, urls)
        self.assertEqual(destination.read_bytes(), payload)

    def test_signed_paths_sizes_hashes_and_duplicates(self):
        pin = {"release_fields": {"Version": "13.8"}, "indexes": {"main/path.xz": {"bytes": 11, "sha256": D}}}
        headers = "Version: 13.8\nComponents: main\nArchitectures: all amd64\nSHA256:\n"
        line = f" {D} 11 main/path.xz\n"
        inputs.release_checks(headers + line, pin)
        for bad in (line.replace("11", "12"), line.replace(D, A),
                    line.replace("main/path.xz", "contrib/path.xz"), line * 2):
            with self.assertRaises(ValueError):
                inputs.release_checks(headers + bad, pin)
        with self.assertRaisesRegex(ValueError, "Version"):
            inputs.release_checks(headers.replace("13.8", "13.9") + line, pin)

    def test_wrong_release_and_wrong_signer(self):
        inrelease = self.root / "InRelease"
        inrelease.write_bytes(b"fixture")
        profile = {"inrelease": {"bytes": 7, "sha256": hashlib.sha256(b"fixture").hexdigest()},
                   "keys": {"authored.asc": {"bytes": 3, "sha256": hashlib.sha256(b"key").hexdigest(),
                                             "primary": "expected-primary", "signing": "expected-signing"}}}
        (self.root / "keys").mkdir()
        (self.root / "keys/authored.asc").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "authored.asc: SHA-256"):
            inputs.authenticate_release(self.root, profile, self.root)
        (self.root / "keys/authored.asc").write_bytes(b"key")
        with patch.object(inputs.subprocess, "run") as tool:
            tool.return_value.stdout = b"[GNUPG:] VALIDSIG wrong-signing 2026-11-21 wrong-primary\n"
            with self.assertRaisesRegex(ValueError, "signer fingerprint"):
                inputs.authenticate_release(self.root, profile, self.root)
        inrelease.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "InRelease: SHA-256"):
            inputs.authenticate_release(self.root, profile, self.root)
