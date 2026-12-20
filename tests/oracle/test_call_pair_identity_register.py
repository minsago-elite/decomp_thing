"""Full register controls using authored metadata and an in-memory Git object store."""

from collections import Counter
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from oracle.call_pairs.identity_register.__main__ import execute
from oracle.call_pairs.identity_register.build import reconstruct
from oracle.call_pairs.identity_register.gitmeta import Object
from oracle.call_pairs.screen.enumerate import POLICY


ROOT = Path(__file__).resolve().parents[2]
CODE = "1" * 40
INPUT = "2" * 40
REGISTRATION = "3" * 40
HEADER = "fixture/shared.h"
GITLINK = "fixture/provider"
UPSTREAM = "reference/compiler/source-lock.json"


def wire(document):
    return (json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def framed(name, version, desc):
    # Concatenation is independent of the register's implementation.
    fields = [name.encode(), version.encode(), desc.encode()]
    return b"".join(struct.pack(f"!Q{len(part)}s", len(part), part) for part in fields)


class FixtureGit:
    """Expose object metadata for every fixture, and bytes for declared metadata only."""

    def __init__(self):
        self.entries = {}
        self.content = {}
        self.reads = []
        self.reverse = False

    def revision(self, revision):
        return {CODE: "a" * 40, INPUT: "b" * 40, REGISTRATION: "c" * 40}[revision]

    def objects(self, revision, paths, *, children=False):
        return {path: node for (rev, path), node in sorted(self.entries.items(), reverse=self.reverse)
                if rev == revision and (path in paths or
                                        (children and any(path.startswith(p + "/") for p in paths)))}

    def blob(self, oid):
        self.reads.append(oid)
        # An opaque-content read must fail the full build immediately.
        if oid not in self.content:
            raise AssertionError("attempt to read an opaque fixture")
        return self.content[oid]

    def put(self, rev, path, data):
        header = f"blob {len(data)}\0".encode()
        oid = hashlib.sha1(header + data, usedforsecurity=False).hexdigest()
        self.content[oid] = data
        self.entries[rev, path] = Object(path, "100644", "blob", oid, len(data))
        return oid

    def opaque(self, revision, path, kind="blob", oid=None, mode="100644"):
        oid = oid or hashlib.sha1(path.encode(), usedforsecurity=False).hexdigest()
        self.entries[revision, path] = Object(path, mode, kind, oid, 5 if kind == "blob" else None)


def fixture_source(name, version, tag, binaries, programs, language, reasons, groups):
    descriptor = tag * 64
    body = {"name": name, "version": version, "directory": f"pool/{name}",
            "descriptors": [{"filename": f"{name}.dsc", "bytes": 32, "sha256": descriptor, "occurrences": 1}],
            "components": [{"bytes": 10, "sha256": "9" * 64,
                            "files": [{"filename": f"{name}.tar.xz", "bytes": 10,
                                       "sha256": "9" * 64, "occurrences": 1}]}],
            "compressed_bytes": 10, "auxiliary": [], "metadata_problems": [],
            "entry_id": framed(name, version, descriptor).hex()}
    return body | {"type": "source", "row_id": sha(wire(body)), "occurrences": 1,
                   "source_contents_name": name, "binary_rows": binaries, "program_binary_rows": programs,
                   "provisional_language": language, "screen_candidate": not reasons, "reasons": reasons,
                   "quarantine_exposure": "name_indication" if groups else "unresolved",
                   "quarantine_name_matches": groups, "component_disposition": None}


def fixture_binary(name, version, arch, tag, source, source_version, joined, program):
    declaration = f"{source} ({source_version})" if source_version != version else source
    body = {"name": name, "version": version, "architecture": arch, "section": "tools",
            "filename": f"pool/{name}_{version}_{arch}.deb", "bytes": 10, "sha256": tag * 64,
            "source_field": declaration, "source_name": source, "source_version": source_version,
            "source_join_kind": "explicit_version" if source_version != version else "implicit_version",
            "binary_only_rebuild": version == source_version + "+b2"}
    return body | {"type": "binary", "row_id": sha(wire(body)), "occurrences": 1,
                   "source_rows": [joined], "source_join": "resolved" if arch == "amd64" else "non_amd64",
                   "contents_join": "amd64_path_claims" if program else "no_installed_program_path"}


class RegisterFixture:
    def __init__(self):
        self.git = FixtureGit()
        self.profile = {"schema": 1, "revisions": {"code": CODE, "input": INPUT, "registration": REGISTRATION},
                        "metadata": {}, "groups": ["kit", "archival", "prior"],
                        "source_locks": [{
                            "role": "upstream", "group": "kit",
                            "path_selector": ["development_identities", 0, "repository_reference"],
                            "identity_selector": ["development_identities", 0],
                        }],
                        "unresolved_groups": {"prior": "Prior exposures still unresolved."},
                        "archival": {"group": "archival", "sources": 2, "binaries": 2,
                                     "variants_per_fixture": 2, "required_sources": [HEADER]},
                        "authored": {"sources": ["caller.c", "callee.c"], "source_comment": 1,
                                     "citation": "https://example.invalid/controls"},
                        "fixture_trees": {
                            "fixture/repairs": {"blobs": 2, "gap": "opaque"},
                            "fixture/samples": {"blobs": None, "gap": "opaque"},
                        },
                        "historical_captures": [{
                            "id": "sample-capture", "line": 2, "commitment_names": ["image", "manifest_sha256"],
                            "opaque": ["study/opaque.json"], "relative_to_lock": "upstream",
                            "lock_relative": ["record.json"], "gap": "No capture provenance attestation.",
                        }],
                        "gitlink": {"path": GITLINK, "url": "https://example.invalid/provider",
                                    "commit": "d" * 40, "mode": "160000"},
                        "citations": {"additional-leads-ruling": "https://example.invalid/leads"},
                        "readiness_gaps": ["Independent prior-exposure evidence is missing."]}
        self.add_metadata()
        self.add_ledger()

    def add(self, role, path, value, *, revision="input", indirect=False):
        data = value if isinstance(value, bytes) else wire(value)
        oid = self.git.put(self.profile["revisions"][revision], path, data)
        pin = {"blob": oid, "bytes": len(data), "sha256": sha(data), "revision": revision}
        if not indirect:
            pin["path"] = path
        self.profile["metadata"][role] = pin

    def set(self, role, value):
        pin = self.profile["metadata"][role]
        self.add(role, pin["path"], value, revision=pin["revision"])

    def add_metadata(self):
        self.add("corpus", "research/corpus.md", b"Authored registration.\n")
        self.add("registration_corpus", "research/corpus.md", b"Authored registration.\n", revision="registration")
        self.add("evaluation", "research/evaluation.md", b"Authored evaluation.\n")
        self.add("control_decision", "research/control.md", b"Authored control.\n")
        self.add("historical_review", "research/history.md",
                 f"Capture\nAn image `sha256:{'3' * 64}` and manifest `{'4' * 64}`.\n".encode())
        self.quarantine = {
            "registration_commit": REGISTRATION,
            "groups": [
                {"id": "kit", "source_name_patterns": ["kit(?:-.*)?"],
                 "development_identities": [{"version": "7.0", "upstream_commit": "e" * 40,
                                             "repository_reference": [UPSTREAM]}],
                 "references": ["study/opaque.json", "research/corpus.md"]},
                {"id": "archival", "development_identities": ["authored"], "references": ["archive/manifest.json"]},
                {"id": "prior", "references": ["https://example.invalid/exposure", "research/history.md"]},
            ],
            "rules": [f"Authored rule {index}" for index in range(7)],
        }
        self.add("quarantine", "research/quarantine.json", self.quarantine)
        self.add("upstream", UPSTREAM, {
            "oracle": {"version": "7.0", "id": "sample-compiler"},
            "revision": {"commit": "e" * 40, "repositoryUrl": "https://example.invalid/compiler",
                         "tag": "r7.0", "tagObject": "f" * 40},
            "source": {"archive": {"sha256": "7" * 64}, "detachedSignature": {"sha256": "8" * 64}},
        }, indirect=True)
        self.screen = {"registration_commit": REGISTRATION,
                       "snapshot": "https://example.invalid/snapshot/dists/test",
                       "inrelease": {"bytes": 3, "sha256": "1" * 64},
                       "indexes": {"index": {"bytes": 7, "sha256": "2" * 64}},
                       "keys": {"archive": {"bytes": 5, "sha256": "3" * 64,
                                            "primary": "4" * 40, "signing": "5" * 40}}}
        self.add("screen", "research/screen.json", self.screen)
        self.add("toolchain", "research/toolchain.json", {
            "schema": 1, "snapshot": "https://example.invalid/snapshot", "origin": "test",
            "release": {"size": 3, "sha256": "1" * 64},
            "index": {"path": "index", "size": 7, "sha256": "2" * 64},
            "keys": [{"name": "archive", "size": 5, "sha256": "3" * 64,
                      "primary": "4" * 40, "signer": "5" * 40}],
            "roots": {"engine": "1.0+b2"}, "revision_choices": {"kernel-headers": "3.0"},
        })
        self.archive = {"schemaVersion": 1, "fixtures": [{
            "id": "authored", "source": "fixture/main.c", "sourceSha256": "6" * 64,
            "sourceFiles": [{"path": "fixture/main.c", "sha256": "6" * 64},
                            {"path": HEADER, "sha256": "7" * 64}],
            "translationUnits": ["fixture/main.c"], "linkOrder": ["main.c"],
            "compilerVariants": ["sample -O2"],
            "binaries": [{"path": "one", "sha256": "8" * 64, "optimization": "O2", "symbols": "stripped"},
                         {"path": "two", "sha256": "9" * 64, "optimization": "O2", "symbols": "present"}],
        }]}
        self.add("archival", "archive/manifest.json", self.archive)
        self.add("authored_control", "control/control.json", {
            "schema": 1, "source_comment": 1,
            "sources": [{"path": "caller.c", "sha256": "1" * 64},
                        {"path": "callee.c", "sha256": "2" * 64}],
            "caller": {"unit": "caller.c", "name": "a"}, "targets": [{"unit": "callee.c", "name": "b"}],
        }, revision="code")
        self.set_gitmodules("https://example.invalid/provider")
        for path in ("study/opaque.json", "reference/compiler/record.json", "archive/fixture/main.c",
                     f"archive/{HEADER}", "archive/one", "archive/two",
                     "fixture/repairs/one", "fixture/repairs/two"):
            self.git.opaque(INPUT, path)
        for path in ("control/caller.c", "control/callee.c"):
            self.git.opaque(CODE, path)
        for path in ("fixture/repairs", "fixture/samples"):
            self.git.opaque(INPUT, path, kind="tree", mode="040000")
        self.git.opaque(INPUT, GITLINK, kind="commit", oid="d" * 40, mode="160000")

    def set_gitmodules(self, url):
        declaration = f'[submodule "{GITLINK}"]\n\tpath = {GITLINK}\n\turl = {url}\n'.encode()
        self.add("gitmodules", ".gitmodules", declaration)

    def add_ledger(self):
        self.sources = {}
        self.binaries = {}
        sources = [
            ("kit-1", "1.0", "a", ["a.c"], "C", [], ["kit"]),
            ("kit-addon", "2.0", "b", ["x.c", "y.cc"], "C++", [], ["kit"]),
            ("headers", "3.0", "c", [], None,
             ["no_qualifying_source_paths", "no_resolved_amd64_binary", "no_resolved_amd64_program_path"], []),
            ("adapter", "4.0", "d", ["a.c"], "C", ["no_resolved_amd64_program_path"], []),
        ]
        binaries = [
            ("engine", "1.0+b2", "amd64", "1", "kit-1", True),
            ("utility", "2.0", "amd64", "2", "kit-addon", True),
            ("kernel-headers", "3.0", "all", "3", "headers", False),
            ("renderer", "4.0", "amd64", "4", "adapter", False),
            ("helper-1", "1.0", "all", "5", "kit-1", False),
        ]
        by_source = {}
        contents = []
        for name, version, tag, paths, lang, reasons, groups in sources:
            source = fixture_source(name, version, tag, [], [], lang, reasons, groups)
            by_source[name] = source
            self.sources[name] = source
            contents.append({"type": "source_contents", "name": name, "appearances": {}, "paths": paths,
                             "c": sum(p.endswith(".c") for p in paths),
                             "cpp": sum(p.endswith(".cc") for p in paths)})
        for name, version, arch, tag, source, program in binaries:
            owning = by_source[source]
            binary = fixture_binary(name, version, arch, tag, source, owning["version"], owning["row_id"], program)
            self.binaries[name] = binary
            if arch == "amd64":
                owning["binary_rows"].append(binary["row_id"])
            if program:
                owning["program_binary_rows"].append(binary["row_id"])
            paths = [{"path": f"/usr/bin/{name}", "provider": "test", "occurrences": 1}] if program else []
            contents.append({"type": "binary_contents", "name": name, "claims": paths, "status": "name_in_packages"})
        self.inputs = {"type": "inputs", "schema": "call-pair-screen-enumeration-v1", "policy": POLICY,
                       "registration": self.screen, "quarantine": copy.deepcopy(self.quarantine),
                       "signers": [["4" * 40, "5" * 40]]}
        self.counts = {
            "type": "counts", "source_names": 4, "source_rows": 4, "source_paragraphs": 4,
            "binary_names": 5, "binary_rows": 5, "binary_paragraphs": 5, "binary_only_rebuilds": 1,
            "binary_architectures": {"amd64": 3, "all": 2},
            "binary_source_joins": {"resolved": 3, "non_amd64": 2},
            "binary_contents_joins": {"amd64_path_claims": 2, "no_installed_program_path": 3},
            "screen_candidates": {"C": 1, "C++": 1}, "excluded_source_rows": 2,
            "source_exclusion_reasons": {"no_resolved_amd64_program_path": 2,
                                         "no_resolved_amd64_binary": 1, "no_qualifying_source_paths": 1},
            "source_outcomes": {"screen_candidate": 2, "no_resolved_amd64_program_path": 1,
                                "no_qualifying_source_paths no_resolved_amd64_binary no_resolved_amd64_program_path": 1},
        }
        self.rows = [self.inputs, *contents, *self.sources.values(), *self.binaries.values(), self.counts]
        self.profile["enumeration"] = {
            "row_types": dict(Counter(r["type"] for r in self.rows)),
            "counts": {"source_rows": 4, "binary_rows": 5, "excluded_source_rows": 2,
                       "screen_candidates": {"C": 1, "C++": 1}},
            "membership_sha256": sha(framed("kit-1", "1.0", "a" * 64) + b"\tC\n"
                                     + framed("kit-addon", "2.0", "b" * 64) + b"\tC++\n"),
            "source_leads": 3, "pattern_groups": {"kit": 2}, "additional_sources": ["adapter"],
            "provisional_leads": {"pattern": 2, "additional": 0},
            "absent_source_names": ["helper"],
            "additional_binary_names": "helper-[0-9]+", "additional_binary_sources": {"kit-1": 1},
            "locked": {"binaries": 3, "bytes": 30, "source_versions": 3, "rebuilds": 1,
                       "dependency_provisionals": 1,
                       "non_amd64": {"kernel-headers": "all"},
                       "anchors": {"kit-1": {"version": "1.0", "binaries": 1}}},
        }
        packages = []
        for name in ("engine", "utility", "kernel-headers"):
            binary = self.binaries[name]
            packages.append({key: binary[key] for key in ("name", "version", "architecture", "sha256")}
                            | {"source": {"name": binary["source_name"], "version": binary["source_version"]},
                               "origin": "test", "path": binary["filename"], "size": binary["bytes"]})
        self.packages = {"schema": 1, "packages": packages}
        self.set_packages()
        self.repin_ledger()

    def set_packages(self):
        self.add("packages", "research/packages.json", self.packages)
        bindings = {}
        for role, key in (("packages", "packages"), ("toolchain", "profile")):
            pin = self.profile["metadata"][role]
            bindings[key] = {"sha256": pin["sha256"], "size": pin["bytes"]}
        self.add("observed", "research/observed.json", {"schema": 2, "bindings": bindings})

    def repin_ledger(self):
        self.raw_ledger = b"".join(map(wire, self.rows))
        self.profile["enumeration"]["ledger"] = {"bytes": len(self.raw_ledger), "sha256": sha(self.raw_ledger)}

    def build(self):
        return reconstruct(self.git, wire(self.profile), io.BytesIO(self.raw_ledger))


class IdentityRegisterTest(unittest.TestCase):
    def setUp(self):
        self.fixture = RegisterFixture()

    def test_full_reconstruction_and_access_boundary(self):
        fixture = self.fixture
        output = fixture.build()
        register = json.loads(output)
        self.assertEqual(register["attestation"]["authority"], "none")
        self.assertEqual(register["attestation"]["readiness"], "withheld")
        self.assertEqual(register["ledger_coverage"]["excluded_source_rows"], 2)
        self.assertEqual(register["ledger_coverage"]["pattern_group_tallies"], {"kit": 2})
        self.assertEqual(register["membership"]["sha256"], fixture.profile["enumeration"]["membership_sha256"])
        self.assertEqual(register["membership"]["entries"], [
            {"entry_id": framed("kit-1", "1.0", "a" * 64).hex(), "language": "C"},
            {"entry_id": framed("kit-addon", "2.0", "b" * 64).hex(), "language": "C++"},
        ])
        packages = {row["name"]: row for row in register["locked_packages"]}
        engine = packages["engine"]
        self.assertEqual((engine["version"], engine["source"]["version"]), ("1.0+b2", "1.0"))
        self.assertEqual(engine["role"], "known-development-or-toolchain")
        self.assertEqual(engine["source_join"], "resolved")
        self.assertTrue(engine["binary_only_rebuild"])
        self.assertEqual(engine["source"]["descriptor"]["sha256"], "a" * 64)
        self.assertEqual(packages["utility"]["role"], "dependency-observation")
        self.assertEqual(packages["kernel-headers"]["source_join"], "non_amd64")
        self.assertEqual(packages["kernel-headers"]["architecture"], "all")
        self.assertEqual(register["additional_binary_leads"][0]["source"]["name"], "kit-1")
        self.assertEqual(register["additional_binary_leads"][0]["source_join"], "non_amd64")
        self.assertEqual([row["name"] for row in register["source_name_leads"]], ["adapter", "kit-1", "kit-addon"])
        self.assertEqual(register["gitlink"]["child_contents"], "unresolved")
        self.assertEqual(register["gitlink"]["source"]["oid"], "d" * 40)
        self.assertEqual(register["gitlink"]["source"]["mode"], "160000")
        self.assertEqual(register["gitlink"]["url"], "https://example.invalid/provider")
        self.assertEqual(register["prior_exposure"][0]["commitments"], {
            "image": "sha256:" + "3" * 64, "manifest_sha256": "4" * 64,
        })
        archive = register["archival_fixtures"]["fixtures"][0]
        self.assertEqual({r["path"]: r["sha256"] for r in archive["source_files"]},
                         {"fixture/main.c": "6" * 64, HEADER: "7" * 64})
        self.assertEqual([r["symbols"] for r in archive["binaries"]], ["stripped", "present"])
        self.assertEqual({r["path"]: r["sha256"] for r in register["authored_control"]["source_files"]},
                         {"caller.c": "1" * 64, "callee.c": "2" * 64})
        self.assertEqual(Counter(fixture.git.reads),
                         Counter(pin["blob"] for pin in fixture.profile["metadata"].values()))
        fixture.git.reverse = True
        self.assertEqual(fixture.build(), output)

    def test_ledger_scan_order_changes_only_the_bindings(self):
        fixture = self.fixture
        original = json.loads(fixture.build())
        fixture.rows.reverse()
        fixture.repin_ledger()
        reversed_register = json.loads(fixture.build())
        for field in ("ledger", "profile"):
            self.assertNotEqual(original.pop(field), reversed_register.pop(field))
        self.assertEqual(original, reversed_register)

    def test_same_size_ledger_change_is_rejected(self):
        fixture = self.fixture
        fixture.raw_ledger = fixture.raw_ledger.replace(b"Authored rule 4", b"Changed! rule 4", 1)
        with self.assertRaisesRegex(ValueError, "ledger SHA-256"):
            fixture.build()

    def test_changed_rule_is_rejected_even_under_a_new_metadata_pin(self):
        fixture = self.fixture
        fixture.quarantine["rules"][3] = "Altered rule"
        fixture.set("quarantine", fixture.quarantine)
        with self.assertRaisesRegex(ValueError, "ledger inputs differ"):
            fixture.build()

    def test_untrusted_metadata_object_is_not_opened(self):
        fixture = self.fixture
        entry = fixture.git.entries[INPUT, "research/quarantine.json"]
        fixture.git.opaque(INPUT, entry.path, oid="0" * 40)
        with self.assertRaisesRegex(ValueError, "quarantine metadata object differs"):
            fixture.build()
        self.assertNotIn("0" * 40, fixture.git.reads)

    def test_missing_header_evidence(self):
        fixture = self.fixture
        del fixture.git.entries[INPUT, f"archive/{HEADER}"]
        with self.assertRaisesRegex(ValueError, "missing or duplicate opaque object"):
            fixture.build()

    def test_missing_header_claim(self):
        fixture = self.fixture
        fixture.archive["fixtures"][0]["sourceFiles"].pop()
        fixture.set("archival", fixture.archive)
        with self.assertRaisesRegex(ValueError, "archival fixture coverage"):
            fixture.build()

    def test_changed_gitlink(self):
        fixture = self.fixture
        fixture.git.opaque(INPUT, GITLINK, kind="commit", oid="9" * 40, mode="160000")
        with self.assertRaisesRegex(ValueError, "gitlink differs"):
            fixture.build()

    def test_changed_gitlink_url(self):
        fixture = self.fixture
        fixture.set_gitmodules("https://example.invalid/substituted")
        with self.assertRaisesRegex(ValueError, "submodule declaration differs"):
            fixture.build()

    def test_changed_lock_architecture(self):
        fixture = self.fixture
        fixture.packages["packages"][2]["architecture"] = "amd64"
        fixture.set_packages()
        with self.assertRaisesRegex(ValueError, "missing locked binary binding"):
            fixture.build()

    def test_binary_only_rebuild_marker_cannot_be_forged(self):
        fixture = self.fixture
        binary = fixture.binaries["engine"]
        replacement = fixture_binary("engine", "1.0+b3", "amd64", "1", "kit-1", "1.0",
                                     binary["source_rows"][0], True)
        # The complete binary identity hashes consistently, but the declaration is a rebuild.
        binary.update(replacement)
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "rebuild marker differs"):
            fixture.build()

    def test_dependency_identity_cannot_be_promoted_by_name_in_output(self):
        def promote(register):
            package = next(row for row in register["locked_packages"] if row["name"] == "utility")
            self.assertEqual(package["role"], "dependency-observation")
            package["role"] = "known-development-or-toolchain"

        self.check_tampered_output(promote)

    def test_invented_separate_source_for_binary_lead(self):
        fixture = self.fixture
        binary = fixture.binaries["helper-1"]
        new = fixture_source("helper", "1.0", "e", [], [], None,
                             ["no_qualifying_source_paths", "no_resolved_amd64_binary",
                              "no_resolved_amd64_program_path"], [])
        fixture.rows.extend([new, {"type": "source_contents", "name": "helper", "appearances": {},
                                   "paths": [], "c": 0, "cpp": 0}])
        binary.update(fixture_binary("helper-1", "1.0", "all", "5", "helper", "1.0", new["row_id"], False))
        fixture.profile["enumeration"]["row_types"]["source"] += 1
        fixture.profile["enumeration"]["row_types"]["source_contents"] += 1
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "unexpected separate source"):
            fixture.build()

    def test_wrong_binary_reverse_join(self):
        fixture = self.fixture
        fixture.sources["headers"]["binary_rows"].append(fixture.binaries["kernel-headers"]["row_id"])
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "reverse mapping differs"):
            fixture.build()

    def test_wrong_source_row_binding_with_valid_binary_identity(self):
        fixture = self.fixture
        fixture.binaries["engine"]["source_rows"] = [fixture.sources["kit-addon"]["row_id"]]
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "binary source_rows differs"):
            fixture.build()

    def test_source_id_is_reframed_even_for_excluded_rows(self):
        fixture = self.fixture
        fixture.sources["headers"]["entry_id"] = fixture.sources["adapter"]["entry_id"]
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "framed source entry ID differs"):
            fixture.build()

    def test_graph_disposition_is_rejected(self):
        fixture = self.fixture
        fixture.sources["kit-1"]["component_disposition"] = "invented"
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "graph disposition"):
            fixture.build()

    def test_duplicate_source_rows_are_rejected(self):
        fixture = self.fixture
        fixture.rows.append(fixture.sources["kit-1"])
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "duplicate source row"):
            fixture.build()

    def test_missing_candidate_row_is_rejected(self):
        fixture = self.fixture
        fixture.rows.remove(fixture.sources["kit-1"])
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "ledger population differs"):
            fixture.build()

    def test_added_distinct_source_row_is_rejected(self):
        fixture = self.fixture
        fixture.rows.append(fixture_source("unregistered", "1", "e", [], [], None, [], []))
        fixture.repin_ledger()
        with self.assertRaisesRegex(ValueError, "ledger population differs"):
            fixture.build()

    def test_same_binary_name_at_a_different_version_is_not_a_lock_match(self):
        fixture = self.fixture
        original = fixture.binaries["kernel-headers"]
        alternate = fixture_binary("kernel-headers", "3.1", "all", "6", "headers", "3.0",
                                   original["source_rows"][0], False)
        fixture.rows.append(alternate)
        fixture.counts["binary_rows"] += 1
        fixture.counts["binary_paragraphs"] += 1
        fixture.counts["binary_architectures"]["all"] += 1
        fixture.counts["binary_source_joins"]["non_amd64"] += 1
        fixture.counts["binary_contents_joins"]["no_installed_program_path"] += 1
        fixture.profile["enumeration"]["counts"]["binary_rows"] += 1
        fixture.profile["enumeration"]["row_types"]["binary"] += 1
        fixture.repin_ledger()
        register = json.loads(fixture.build())
        headers = [p["version"] for p in register["locked_packages"] if p["name"] == "kernel-headers"]
        self.assertEqual(headers, ["3.0"])

    def test_added_or_dropped_membership_is_rejected(self):
        self.check_tampered_output(lambda r: r["membership"]["entries"].pop())
        self.check_tampered_output(lambda r: r["membership"]["entries"].append(
            {"entry_id": framed("invented", "1", "e" * 64).hex(), "language": "C"}))

    def test_membership_digest_is_independent(self):
        fixture = self.fixture
        fixture.profile["enumeration"]["membership_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "membership SHA-256"):
            fixture.build()

    def test_altered_or_missing_evidence_rejected(self):
        self.check_tampered_output(lambda r: r["metadata"].pop("gitmodules"))
        self.check_tampered_output(lambda r: r["archival_fixtures"]["fixtures"][0]["source_files"][0].update(
            sha256="0" * 64))

    def check_tampered_output(self, mutate):
        fixture = self.fixture
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="identity-test-", dir=build) as scratch:
            ledger = Path(scratch) / "fixture.jsonl"
            output = Path(scratch) / "register.json"
            ledger.write_bytes(fixture.raw_ledger)
            profile = wire(fixture.profile)
            built = execute("build", ledger, output, fixture.git, profile)
            self.assertEqual(execute("verify", ledger, output, fixture.git, profile), built)
            with self.assertRaises(FileExistsError):
                execute("build", ledger, output, fixture.git, profile)
            self.assertEqual(sha(output.read_bytes()), built)
            changed = json.loads(output.read_bytes())
            mutate(changed)
            output.write_bytes(wire(changed))
            with self.assertRaisesRegex(ValueError, "differs from reconstructed"):
                execute("verify", ledger, output, fixture.git, profile)


if __name__ == "__main__":
    unittest.main()
