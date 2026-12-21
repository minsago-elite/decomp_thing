"""Authored controls for the same-link source contract."""

from contextlib import chdir
from copy import deepcopy
from dataclasses import replace
from io import BytesIO
import subprocess
import sys
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from oracle.call_pairs.same_link_source.canonical import (
    EvidenceError, aid, canonical, digest, identity, installed_path, parse, rid, source_id,
)
from oracle.call_pairs.same_link_source.elf import Elf, ProjectedBytes, intersect_relocations
from oracle.call_pairs.same_link_source.dwarf import inspect as inspect_dwarf
from oracle.call_pairs.same_link_source.recon_dwarf import inspect as reconstruct_dwarf
from oracle.call_pairs.same_link_source.decoder import classify, decode, decode_prefix
from oracle.call_pairs.same_link_source.graph import Graph, link_input_path
from oracle.call_pairs.same_link_source import __main__ as replay, supplement
from oracle.call_pairs.same_link_source import machine as machine_reader
from oracle.call_pairs.same_link_source import recon_machine
from oracle.call_pairs.same_link_source import dwarf as dwarf_reader
from oracle.call_pairs.same_link_source.project_text import project as project_assembly
from oracle.call_pairs.same_link_source.reconcile import (
    Facts, census, coalesce, gap_rows, reconcile, span,
)

from oracle.call_pairs.same_link_source.reconstruction import reconstruct

from tests.oracle.same_link_source.controls import typed_elf
from tests.oracle.same_link_source import fixture_decode, fixtures, harness, identity_controls
from tests.oracle.same_link_source.fixture_decode import reconstruction as bounded_decoder
from tests.oracle.same_link_source import fixture_source
from tests.oracle.same_link_source.scenarios import POSSIBLE, SCENARIOS

SUBJECT = ["fixture", "adjacent"]
POLICY = "0" * 64
RICH = "a/fixture/rich"
OWNER = {"file": RICH, "table": 5, "index": 1}
PARENT = ["dwarf", 1, "0x0", "0x10", 46]
LOCATORS = [
    ["dwarf", 1, "0x0", "0x20", 72],
    ["dwarf", 1, "0x0", "0x30", 72],
    ["object", "a/fixture/caller.o", 2, "0x80", [3, "0x80", "0x8b", 14]],
    ["object", "a/fixture/caller.o", 2, "0x85", [3, "0x80", "0x8b", 14]],
]
FACTS = Facts((5, 1), OWNER, 0x160, True, (0x80, 0x10b), (RICH,))


def attribute(code, address, ordinal=0):
    return {"ordinal": ordinal, "code": code, "encodedForm": 1, "form": 1, "offset": "0x21",
            "raw": int(address, 16).to_bytes(8, "little").hex(),
            "decodedKind": "address", "decoded": address}


def typed(locator, following, instruction=None, reasons=()):
    i = attribute(0x81, instruction) if instruction else None
    r = attribute(0x7d, following, int(i is not None)) if following else None
    return {"id": rid(locator), "locator": locator, "parent": PARENT, "ancestors": [],
            "children": [], "instruction": i, "return": r, "attributes": [a for a in (i, r) if a],
            "origins": [], "reasonCodes": list(reasons)}


def machine(locator, instruction, following, target, kind="ordinary-direct-call", reasons=()):
    def located(value):
        return {"space": "elf-va", "offset": value} if value is not None else None
    return {"id": rid(locator), "locator": locator, "instruction": located(instruction),
            "return": located(following), "target": located(target), "kind": kind, "reasonCodes": list(reasons)}


def docs(role, rows, *, failed=False):
    errors = [{"range": None, "reason": "inspection-failed", "evidence": []}] if failed else []
    return census(SUBJECT, role, POLICY, POLICY, POLICY, [RICH], rows, errors=errors)


def affected(dispositions, row):
    return next(d for d in dispositions if d["raw"][1] == row["id"])


class SameLinkSourceDwarfTest(unittest.TestCase):
    def inspect(self, sites, **dwarf_options):
        files, _ = fixtures.build(sites, dwarf_kwargs=dwarf_options)
        raw = files["rich"]
        elf = Elf.full(raw, RICH)
        producer = inspect_dwarf(elf, b"A", [RICH], harness.REGISTRATION)
        reconstruction = reconstruct_dwarf(elf, raw, b"A", [RICH], harness.REGISTRATION)
        self.assertEqual(producer, reconstruction)
        self.assertEqual(producer[3:5], ([], []))
        return producer[:2]

    def test_adjacent_fixture_has_resolvable_dies_at_the_registered_offsets(self):
        rows, facts = self.inspect(None)
        self.assertEqual([row["locator"] for row in rows], LOCATORS[:2])
        self.assertEqual([row["origins"] for row in rows], [
            [["dwarf", 1, "0x80", "0x90", 46]],
            [["dwarf", 1, "0x80", "0xa0", 46]],
        ])
        self.assertEqual([facts[row["id"]].target for row in rows], [0x160, 0x180])

    def test_invalid_addrx_is_the_only_malformed_address_evidence(self):
        files, _ = fixtures.build(**SCENARIOS["addrx-unresolved"])
        rich = Elf.full(files["rich"], RICH)
        address_table = rich.section_data(rich.named(b".debug_addr"))
        self.assertEqual(int.from_bytes(address_table[:4], "little"), len(address_table) - 4)
        self.assertEqual(address_table[4:8], bytes.fromhex("05000800"))
        rows, _, _, gaps, errors, _ = inspect_dwarf(rich, b"A", [RICH], harness.REGISTRATION)
        self.assertFalse(gaps or errors)
        row, = rows
        self.assertEqual(row["reasonCodes"], ["unsupported-form"])
        self.assertEqual(row["parent"], ["dwarf", 1, "0x0", "0x14", 46])
        self.assertEqual((row["return"]["raw"], row["return"]["decoded"]), ("09", None))

    def test_same_unit_reference_and_section_relative_reference(self):
        for form, value, origin, reasons, target in (
            ("ref4", 0x90, [], ["unsupported-form", "unsupported-origin"], None),
            ("ref_addr", 0x90, [["dwarf", 1, "0x80", "0x90", 46]], [], 0x160),
            ("ref4", 0x10, [["dwarf", 1, "0x0", "0x10", 46]], [], 0x80),
        ):
            with self.subTest(form=form, value=value):
                rows, facts = self.inspect([{"ret": 0x105, "origin": value,
                                             "origin_form": fixtures.B.DW[form]}])
                row, = rows
                self.assertEqual(row["origins"], origin)
                self.assertEqual(row["reasonCodes"], reasons)
                self.assertEqual(row["attributes"][-1]["raw"], value.to_bytes(4, "little").hex())
                self.assertEqual(facts[row["id"]].target, target)

    def test_declaration_requires_an_exact_external_definition(self):
        for options, reason, target in (
            ({"declaration": b"B"}, [], 0x160),
            ({"declaration": b"B", "companion_name": b"x"}, ["missing-linkage"], None),
            ({"declaration": b"b"}, ["missing-linkage"], None),
            ({"nonexternal": ("B",)}, ["missing-linkage"], None),
        ):
            with self.subTest(options=options):
                rows, facts = self.inspect([{"ret": 0x105, "origin": "B"}], **options)
                row, = rows
                self.assertEqual(row["reasonCodes"], reason)
                self.assertEqual(facts[row["id"]].target, target)


class SameLinkSourceAuthoredTest(unittest.TestCase):
    def run_both(self, options):
        left, right = harness.both(**options)
        self.assertEqual(left, right)
        return left

    def test_every_portable_source_and_recovery_input_regenerates_exactly(self):
        expected = fixture_source.resources(check_gnu=True)
        resource_root = fixture_source.ROOT
        paths = {path.relative_to(resource_root).as_posix()
                 for part in ("source", "recovery") for path in (resource_root / part).iterdir()}
        self.assertEqual(paths, expected.keys())
        self.assertLess(sum(len(data) for data in expected.values()), 600_000)
        for name, data in expected.items():
            with self.subTest(name=name):
                path = resource_root / name
                self.assertFalse(path.is_symlink())
                self.assertEqual(path.read_bytes(), data)

    def test_stale_function_evidence_fails_at_each_native_reader(self):
        files, _ = fixtures.build(selected_geometry=True, **SCENARIOS["addrx-unresolved"])
        claims = fixture_source.expected_functions("addrx-unresolved")
        for mode in ("producer", "reconstruction"):
            fixture_source.verify_functions(files["rich"], claims, mode)
            for field, part, stale in (("die", 3, "0x10"), ("symbol", 2, 5)):
                changed = deepcopy(claims)
                changed["oa"][field][part] = stale
                with self.subTest(mode=mode, field=field), self.assertRaisesRegex(EvidenceError, "stale fixture"):
                    fixture_source.verify_functions(files["rich"], changed, mode)

    def test_role_bindings_cover_every_active_local_helper(self):
        modes = ("producer", "reconstruction")
        authored_catalogs = [identity_controls.file_roles(identity_controls.role_bindings(mode, fixture=True))
                             for mode in modes]
        self.assertLessEqual(identity_controls.profiled(lambda: fixture_source.resources(check_gnu=True)),
                             set().union(*authored_catalogs))
        elf_projection = identity_controls.profiled(lambda: ProjectedBytes.from_bytes(b"code", [[0, 4]]))
        required = {identity_controls.SOURCE / name for name in ("elf.py", "reconcile.py")}
        self.assertLessEqual(required, elf_projection)
        read = Path.read_bytes
        for fixture in (False, True):
            for mode in modes:
                active = identity_controls.active_roles(mode, fixture=fixture)
                self.assertLessEqual(elf_projection, active["elf"])
                baseline = identity_controls.role_bindings(mode, fixture=fixture)
                declared = identity_controls.file_roles(baseline)
                identity_controls.require_role_coverage(active, declared)
                original = identity_controls.identities(baseline)
                for helper in sorted(set.union(*active.values())):
                    with self.subTest(fixture=fixture, mode=mode, helper=helper):
                        roles = {role for role, paths in active.items() if helper in paths}
                        self.assertLessEqual(roles, declared.get(helper, set()))

                        def changed(path):
                            data = read(path)
                            return data + b"\n# helper mutation\n" if path.resolve() == identity_controls.REPOSITORY / helper else data

                        with patch.object(Path, "read_bytes", changed):
                            altered = identity_controls.role_bindings(mode, fixture=fixture)
                        altered_hashes = identity_controls.identities(altered)
                        self.assertEqual({role for role in original if original[role] != altered_hashes[role]},
                                         declared[helper])
                if fixture:
                    self.assertNotIn(identity_controls.SOURCE / "recon_decode.py", declared)
                    self.assertNotIn(identity_controls.AUTHORED / "controls.py", declared)

    def test_role_audit_rejects_empty_results_and_unbound_nested_imports(self):
        audit = identity_controls
        with self.assertRaisesRegex(AssertionError, "empty local execution profile"):
            audit.profiled(lambda: None)
        with self.assertRaisesRegex(AssertionError, "empty active closure for elf"):
            audit.require_role_coverage({"elf": set()}, {})
        read = Path.read_bytes

        def with_unbound_import(path):
            data = read(path)
            if path == audit.REPOSITORY / audit.SOURCE / "elf.py":
                data += b"\ndef new_helper():\n    from .project_text import project\n"
            return data

        files, _ = fixtures.build()
        with chdir(audit.REPOSITORY / "tests"):
            profile = audit.profiled(lambda: ProjectedBytes.from_bytes(b"code", [[0, 4]]))
            self.assertLessEqual({audit.SOURCE / f for f in ("elf.py", "reconcile.py")}, profile)
            for fixture in (False, True):
                for mode in ("producer", "reconstruction"):
                    with self.subTest(fixture=fixture, mode=mode):
                        active = audit.active_roles(mode, fixture=fixture)
                        self.assertLessEqual(profile, active["elf"])
                        catalog = audit.role_bindings(mode, fixture=fixture)
                        declared = audit.file_roles(catalog)
                        audit.require_role_coverage(active, declared)
                        if fixture:
                            executed = audit.profiled(lambda: harness.run(files, mode))
                            self.assertLessEqual(executed, set(declared))
                        self.assertEqual(Path.cwd(), audit.REPOSITORY / "tests")
                        with patch.object(Path, "read_bytes", with_unbound_import):
                            changed = audit.active_roles(mode, fixture=fixture)
                        with self.assertRaisesRegex(AssertionError, r"unbound active elf imports: .*project_text\.py"):
                            audit.require_role_coverage(changed, declared)

    def test_unresolved_extent_can_conceal_only_matching_endpoints(self):
        for split in (False, True):
            for endpoint in (0x105, 0x107, 0x108):
                with self.subTest(split=split, endpoint=hex(endpoint)):
                    files, _ = fixtures.build(selected_geometry=True, possible=True, split_contribution=split,
                                              sites=[{"ret": endpoint, "origin": "B"}])
                    reason = "coverage-gap" if endpoint == 0x107 or (split and endpoint == 0x105) else "missing-machine-record"
                    for mode in ("producer", "reconstruction"):
                        _, typed, machine, edges, _, dispositions = harness.run(files, mode)
                        self.assertEqual(edges, [])
                        possible, = (row for row in machine["records"] if row["kind"] == "possible-transfer")
                        self.assertEqual((possible["instruction"], possible["linkedBytes"], possible["return"]),
                                         ({"space": "elf-va", "offset": "0x105"}, "0f3f", None))
                        self.assertEqual(affected(dispositions, typed["records"][0])["reasons"], [reason])

        # Simulate the earlier coverage decision without modifying either raw census.
        files, _ = fixtures.build(selected_geometry=True, possible=True, sites=[{"ret": 0x107, "origin": "B"}])
        before = harness.normalized(harness.run(files, "producer"))
        actual = machine_reader.covered

        def ignore_possible_transfer(boundaries, row, checked):
            return actual({point: replace(insn, kind=None) if insn.kind == "possible-transfer" else insn
                           for point, insn in boundaries.items()}, row, checked)

        primary, other = self.assert_reader_fault(files, machine_reader, "covered", ignore_possible_transfer,
                                                   document=5)
        self.assertEqual(primary[:4], before[:4])
        self.assertEqual(affected(primary[5], primary[1]["records"][0])["reasons"], ["missing-machine-record"])
        self.assertEqual(affected(other[5], other[1]["records"][0])["reasons"], ["coverage-gap"])

    def test_shared_encoder_cannot_drop_an_interval_retained_by_both_readers(self):
        from oracle.call_pairs.same_link_source import reconcile as codec

        files, _ = fixtures.build(selected_geometry=True, possible=True, split_contribution=True,
                                  sites=[{"ret": 0x105, "origin": "B"}])
        gap = span("linked-section", RICH, 3, 0x84, 0x85)
        union = codec.union

        def faulty(intervals):
            return [extent for extent in union(intervals) if extent != (0x84, 0x85)]

        for mode in ("producer", "reconstruction"):
            machine = harness.run(files, mode)[2]
            self.assertIn(gap, [item["range"] for item in machine["gaps"]])
            raw_gaps = []

            def record(subject, role, reader, producer, policy, inputs, records, coverage, gaps, errors):
                if role == "machine":
                    raw_gaps.extend(gaps)
                return census(subject, role, reader, producer, policy, inputs, records, coverage, gaps, errors)

            with self.subTest(mode=mode), patch.object(codec, "union", faulty), patch.object(harness, "census", record):
                with self.assertRaisesRegex(EvidenceError, "census range conservation"):
                    harness.run(files, mode)
                self.assertIn((gap, "unclaimed-range"), raw_gaps)

    def test_range_conservation_covers_unknown_ranges_keys_and_legal_coalescing(self):
        from oracle.call_pairs.same_link_source import reconcile as codec

        left = span("linked-section", RICH, 3, 1, 5)
        right = span("linked-section", RICH, 3, 4, 8)
        end = span("linked-section", RICH, 3, 8, 9)
        unknown = span("linked-load", RICH, 0, None, None)
        result = census(SUBJECT, "machine", POLICY, POLICY, POLICY, [RICH], [],
                        [right, left, end], [(unknown, "unclaimed-range"), (left, "mapping-mismatch")])
        self.assertEqual(result["coverage"], [span("linked-section", RICH, 3, 1, 9)])
        self.assertEqual(len(result["gaps"]), 2)
        for raw, wrong in (
            ([(left, None)], [(left | {"file": "a/fixture/stripped"}, None)]),
            ([(left, None)], [(left | {"axis": "linked-load", "section": None, "segment": 0}, None)]),
            ([(left, None)], [(left | {"section": 4}, None)]),
            ([(unknown, "unclaimed-range")], [(unknown | {"segment": 1}, "unclaimed-range")]),
            ([(unknown, "unclaimed-range")], []),
            ([(left, "mapping-mismatch")], [(left, "unclaimed-range")]),
            ([(left, None)], [(left, None), (left, None)]),
        ):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(EvidenceError, "census range conservation"):
                codec._check_ranges(raw, wrong)

    def test_each_authored_decoder_accepts_only_exact_unclassified_locations(self):
        configured = (lambda raw: fixture_decode.producer(fixture_decode.bounded_primary, raw),
                      fixture_decode.reconstruction)
        for adapter in configured:
            for file, section, point in ((RICH, 3, 0x105), ("a/fixture/caller.o", 2, 0x85),
                                         ("a/fixture/caller.o", 5, 0)):
                def observation(name, index, address):
                    return canonical({"schemaVersion": 1, "profile": "authored-unclassified-x86-64",
                                      "windows": [[name, index, address, "0f3f"]]})

                decode, verify = adapter(observation(file, section, point))
                with self.assertRaisesRegex(EvidenceError, "authored decoder bytes differ"):
                    decode(file, section, point, b"\x90\x90")
                with self.assertRaisesRegex(EvidenceError, "authored decoder observation omitted"):
                    verify()
                rows, failure = decode(file, section, point, b"\x0f\x3f")
                verify()
                self.assertIsNone(failure)
                self.assertEqual([(row.address, row.raw, row.kind) for row in rows],
                                 [(point, b"\x0f\x3f", "possible-transfer")])
                for altered in ((file, section, point + 1), (file, 7, point), ("a/fixture/callees.o", section, point)):
                    with self.subTest(adapter=adapter, altered=altered), self.assertRaisesRegex(
                            EvidenceError, "invalid authored decoder observation"):
                        adapter(observation(*altered))

    def assert_reader_fault(self, files, module, function, faulty, *, document):
        expected = harness.normalized(harness.run(files, "reconstruction"))
        self.assertEqual(expected, harness.normalized(harness.run(files, "producer")))
        with patch.object(module, function, side_effect=faulty):
            producer = harness.normalized(harness.run(files, "producer"))
            reconstruction = harness.normalized(harness.run(files, "reconstruction"))
        self.assertEqual(expected, reconstruction)
        self.assertNotEqual(producer[document], reconstruction[document])
        return producer, reconstruction

    def test_reader_fault_loses_the_specific_linked_interval(self):
        files, _ = fixtures.build(possible=True, split_contribution=True)
        complement = machine_reader.complement

        def omit(start, end, claimed):
            return [(a, b) for a, b in complement(start, end, claimed) if (a, b) != (0x84, 0x85)]

        producer, reconstruction = self.assert_reader_fault(
            files, machine_reader, "complement", omit, document=2)
        gap = span("linked-section", RICH, 3, 0x84, 0x85)
        self.assertFalse(any(row["range"] == gap for row in producer[2]["gaps"]))
        self.assertTrue(any(row["range"] == gap for row in reconstruction[2]["gaps"]))

    def test_reader_fault_suppresses_true_tail_flag(self):
        files, _ = fixtures.build(**SCENARIOS["tail-call"])
        baseline = harness.run(files, "producer")
        producer, reconstruction = self.assert_reader_fault(
            files, dwarf_reader, "_true_tail_flag", lambda _flags: False, document=1)
        self.assertEqual([row["attributes"] for row in producer[1]["records"]],
                         [row["attributes"] for row in reconstruction[1]["records"]])
        self.assertEqual(sum(edge["status"] == "supported" for edge in baseline[3]), 1)
        self.assertEqual(sum(edge["status"] == "supported" for edge in producer[3]), 2)
        self.assertEqual(sum(edge["status"] == "supported" for edge in reconstruction[3]), 1)

    def test_reader_faults_change_pairing_successor_placement_target_and_relocation(self):
        files, _ = fixtures.build()
        pairing, successor = machine_reader._same_transfer, machine_reader._successor
        placement, target = machine_reader._exact_place, machine_reader._target_symbol
        overlaps = machine_reader.intersect_relocations
        faults = (
            ("_same_transfer", lambda row, peer: row.address != 0x80 and pairing(row, peer)),
            ("_successor", lambda row, starts: None if row.address == 0x80 else successor(row, starts)),
            ("_exact_place", lambda elf, obj, section, options: None if obj.file.endswith("caller.o")
             else placement(elf, obj, section, options)),
            ("_target_symbol", lambda images, symbols, name, va: ([], None) if va == 0x160
             else target(images, symbols, name, va)),
            ("intersect_relocations", lambda rows, start, end: [] if start == 0x80 else overlaps(rows, start, end)),
        )
        for function, fault in faults:
            with self.subTest(function=function):
                producer, reconstruction = self.assert_reader_fault(files, machine_reader, function, fault, document=2)
                self.assertNotEqual(producer[5], reconstruction[5])

    def test_reader_fault_changes_coverage_disposition_with_raw_documents_intact(self):
        files, _ = fixtures.build(possible=True, sites=[{"ret": 0x105, "origin": "B"}])
        producer, reconstruction = self.assert_reader_fault(
            files, machine_reader, "covered", lambda *_: False, document=5)
        self.assertEqual(producer[:3], reconstruction[:3])
        first, = reconstruction[1]["records"]
        self.assertEqual(affected(producer[5], first)["reasons"], ["coverage-gap"])
        self.assertEqual(affected(reconstruction[5], first)["reasons"], ["missing-machine-record"])

    def test_overflowing_relocation_retains_native_row_and_limits_support(self):
        row = (2**64 - 2, 2, 0, 0)
        for options in ({"extra_obj_relocs": [row]}, {"dyn_relocs": [row]}):
            with self.subTest(options=options):
                _, _, machine, edges, _, _ = self.run_both(options)
                first, = (record for record in machine["records"] if record["locator"] == LOCATORS[2])
                self.assertIn("arithmetic-overflow", first["reasonCodes"])
                self.assertTrue(first["unboundedRelocations"])
                self.assertTrue(all(edge["status"] != "supported" for edge in edges))

    def test_adjacent_source_reconstructed_from_native_files(self):
        image, dwarf, machine, edges, groups, dispositions = self.run_both(SCENARIOS["base"])
        self.assertEqual(image["imageBase"], "0x0")
        self.assertEqual([row["locator"] for row in dwarf["records"]], LOCATORS[:2])
        calls = [row for row in machine["records"] if row["kind"] == "ordinary-direct-call"]
        self.assertEqual([row["locator"] for row in calls], LOCATORS[2:])
        self.assertEqual([(row["instructionRva"], row["returnRva"], row["targetRva"])
                          for row in sorted(edges, key=lambda row: row["instructionRva"])],
                         [("0x100", "0x105", "0x160"), ("0x105", "0x10a", "0x180")])
        for typed_row, machine_row in zip(dwarf["records"], calls, strict=True):
            d, m = affected(dispositions, typed_row), affected(dispositions, machine_row)
            self.assertEqual((d["kind"], m["kind"], m["group"]), ("normalized", "deduplicated", d["group"]))
            group, = (row for row in groups if row["id"] == d["group"])
            self.assertEqual(group["members"], [["dwarf", typed_row["id"]], ["machine", machine_row["id"]]])
        self.assertEqual([row["kind"] for row in machine["records"] if row not in calls], ["return"] * 3)

    def test_mutations_keep_precise_obligations_and_edge_reasons(self):
        expected = {
            "swapped-targets": [("unproved", ["target-mismatch"])] * 2,
            "ambiguous-return": [("supported", []), *(("unproved", ["ambiguous-return"]),) * 2],
            "ambiguous-both": [("unproved", ["ambiguous-instruction", "ambiguous-return"])] * 2,
            "only-second": [("supported", [])],
            "empty-typed": [],
            "lexical-parent": [("supported", []), ("unproved", ["nested-parent", "unowned"])],
            "tail-call": [("supported", []), ("unproved", ["tail-call"])],
            "missing-origin": [("supported", []), ("unproved", ["missing-origin"])],
            "object-write": [("unproved", ["object-relocation"])] * 2,
            "object-write-before": [("supported", [])] * 2,
            "dynamic-write": [("unproved", ["dynamic-write"])] * 2,
            "dynamic-write-shifted": [("supported", []), ("unproved", ["dynamic-write"])],
            "packed-table": [("unproved", ["unknown-relocation"])] * 2,
            "addrx-unresolved": [],
            "failed-after-second": [("unproved", ["dependency-unavailable"])],
        }
        for case in ("conflict-instruction", "conflict-return"):
            expected[case] = [("conflict", ["ambiguous-instruction", "ambiguous-return", "coordinate-conflict"])] * 2
            expected[case].append(("supported", []))
        for case, signature in expected.items():
            with self.subTest(case=case):
                _, dwarf, machine, edges, _, dispositions = self.run_both(SCENARIOS[case])
                self.assertEqual(sorted((edge["status"], edge["reasons"]) for edge in edges), signature)
                for role, document in (("dwarf", dwarf), ("machine", machine)):
                    refs = [row["raw"][1] for row in dispositions if row["raw"][0] == role]
                    self.assertEqual(refs, sorted(row["id"] for row in document["records"]))
                if case in {"only-second", "empty-typed", "addrx-unresolved", "failed-after-second"}:
                    m1, = [row for row in machine["records"] if row["instruction"]["offset"] == "0x100"]
                    reason = {"addrx-unresolved": "coverage-gap", "failed-after-second": "dependency-unavailable"}
                    self.assertEqual(affected(dispositions, m1)["reasons"],
                                     [reason.get(case, "missing-typed-record")])
                if case == "failed-after-second":
                    self.assertIsNone(dwarf["count"])
                    self.assertEqual(dwarf["errors"][0]["reason"], "unsupported-unit")
                    self.assertEqual(dwarf["records"][0]["return"]["decoded"], "0x10a")

    def test_linked_transfer_disagreement_preserves_both_views_and_successor(self):
        _, _, machine, edges, _, _ = self.run_both(SCENARIOS["changed-opcode"])
        original, = (row for row in machine["records"] if row["locator"] == LOCATORS[2])
        self.assertEqual((original["kind"], original["objectBytes"], original["linkedBytes"]),
                         ("ordinary-direct-call", "e800000000", None))
        linked, = (row for row in machine["records"] if row["locator"] == ["linked", RICH, 3, "0x80"])
        self.assertEqual((linked["kind"], linked["objectBytes"], linked["linkedBytes"]),
                         ("direct-jump", None, "e95b000000"))
        self.assertIn("placement-mismatch", original["reasonCodes"])
        self.assertEqual([row["instructionRva"] for row in edges if row["status"] == "supported"], ["0x105"])
        self.assertFalse(machine["errors"])

    def test_partial_load_overlap_partitions_the_mapping_and_blocks_whole_call(self):
        _, _, machine, edges, _, _ = self.run_both({"overlapping_load": True})
        first, = (row for row in machine["records"] if row["locator"] == LOCATORS[2])
        self.assertEqual(first["linkedBytes"], "e85b000000")
        self.assertIn("mapping-mismatch", first["reasonCodes"])
        self.assertEqual([edge["instructionRva"] for edge in edges if edge["status"] == "supported"], ["0x105"])
        section, = [row["range"] for row in machine["gaps"] if row["reason"] == "mapping-mismatch"
                    and row["range"]["axis"] == "linked-section"]
        self.assertEqual(section, span("linked-section", RICH, 3, 0x82, 0x83))
        self.assertTrue(any(row["reason"] == "mapping-mismatch" and row["range"]["segment"] == 1
                            for row in machine["gaps"]))

    def test_truncated_last_instruction_retains_both_decoded_calls(self):
        obj = fixtures.a_text(b"\xe8" + bytes(4), b"\xe8" + bytes(4))
        _, _, machine, edges, _, _ = self.run_both({"obj_a_bytes": obj[:-1] + b"\x0f",
                                                   "text_edits": {0x10a: b"\x0f"}})
        self.assertEqual(machine["status"], "failed")
        self.assertIsNone(machine["count"])
        self.assertEqual({row["range"]["axis"] for row in machine["errors"]}, {"object-section", "linked-section"})
        self.assertEqual({row["locator"][3] for row in machine["records"] if row["kind"] == "ordinary-direct-call"},
                         {"0x80", "0x85"})
        self.assertTrue(all(edge["status"] == "unproved" for edge in edges))

    def test_wrong_interior_exchanged_and_ambiguous_targets_stay_unproved(self):
        cases = (
            ({"text_edits": {0x101: b"\x5c"}}, "unstable-bytes", [], "0x161"),
            ({"listing_text_overrides": {5: "\tcall C@PLT", 6: "\tcall B@PLT"},
              "obj_relocs": [(0x81, 4, 3, -4), (0x86, 4, 2, -4)]}, "unstable-bytes", [0x160], "0x160"),
            ({"extra_symbols": (("B", 0x160, 1, 3),)}, "ambiguous-target", [0x160, 0x160], "0x160"),
        )
        for options, reason, targets, address in cases:
            with self.subTest(options=options):
                _, _, machine, edges, _, _ = self.run_both(options)
                first, = (row for row in machine["records"] if row["locator"] == LOCATORS[2])
                self.assertIn(reason, first["reasonCodes"])
                self.assertEqual(first["target"]["offset"], address)
                self.assertEqual([int(row["start"], 16) for row in first["targetSymbols"]], targets)
                self.assertTrue(all(edge["status"] != "supported" for edge in edges if edge["machine"] == first["id"]))

    def test_object_only_overlap_retains_both_candidate_symbols(self):
        _, _, machine, _, _, _ = self.run_both({"extra_symbols": (("overlap", 0x81, 1, 2),)})
        row, = (item for item in machine["records"] if item["locator"] == LOCATORS[2])
        self.assertEqual(len(row["objectOwners"]), 2)
        self.assertEqual(len(row["linkedOwners"]), 1)
        self.assertIn("ambiguous-owner", row["reasonCodes"])

    def test_reconstruction_keeps_its_decision_when_producer_changes_ownership(self):
        files, _ = fixtures.build()
        correct = machine_reader._record

        def faulty(*args, **kwargs):
            row, facts = correct(*args, **kwargs)
            if row and row["locator"] == LOCATORS[2]:
                row["linkedOwners"] = []
                row["reasonCodes"] = ["unowned"]
                facts = Facts(evidence=facts.evidence)
            return row, facts

        expected = harness.run(files, "reconstruction")
        with patch.object(machine_reader, "_record", side_effect=faulty):
            self.assertEqual(expected, harness.run(files, "reconstruction"))
            incorrect = harness.run(files, "producer")
        self.assertNotEqual(expected[2], incorrect[2])
        self.assertNotEqual(expected[3:], incorrect[3:])

    def test_target_arithmetic_underflow_retains_the_native_instruction(self):
        scratch = Path("build/tmp")
        scratch.mkdir(parents=True, exist_ok=True)
        code = bytes.fromhex("e8faffffffc3")
        independent, verify = bounded_decoder(None)
        for decoder in (lambda: decode_prefix("objdump", "gnu", 0, code, scratch),
                        lambda: independent("a/fixture/caller.o", 2, 0, code)):
            with self.subTest(decoder=decoder):
                rows, failure = decoder()
                self.assertIsNone(failure)
                self.assertEqual([(row.kind, row.target, row.issue) for row in rows],
                                 [("ordinary-direct-call", None, "arithmetic-overflow"), ("return", None, None)])
        verify()

    def test_two_conflicting_singletons_stop_without_a_same_kind_edge(self):
        _, dwarf, _, edges, groups, dispositions = self.run_both({"sites": [
            {"pc": 0x90, "ret": 0x95, "origin": "B"}, {"pc": 0x91, "ret": 0x95, "origin": "B"},
        ]})
        self.assertFalse(edges)
        self.assertTrue(replay._conflict_present(edges, groups))
        for row in dwarf["records"]:
            self.assertIn("coordinate-conflict", affected(dispositions, row)["reasons"])

    def test_load_only_bytes_keep_their_residual_axis(self):
        _, _, machine, _, _, _ = self.run_both(SCENARIOS["base"])
        load_gap, = (row for row in machine["gaps"] if row["range"]["axis"] == "linked-load")
        self.assertEqual(load_gap["range"], span("linked-load", RICH, 0, 0, 0x80))
        self.assertEqual((load_gap["reason"], load_gap["count"]), ("unclaimed-range", None))

    def test_zero_fill_and_inter_section_padding_have_exact_residual_classification(self):
        for header, expected, supported in (
            ((0x410, 0x410, 0, 3), span("linked-load", RICH, 1, 0, 3), 2),
            ((0x202, 0x102, 0, 1), span("linked-section", RICH, 3, 0x82, 0x83), 1),
            ((0x201, 0x101, 1, 2), span("linked-section", RICH, 3, 0x81, 0x83), 1),
        ):
            with self.subTest(header=header):
                _, _, machine, edges, _, _ = self.run_both({"residual_load": header})
                reason = "unclaimed-range" if expected["axis"] == "linked-load" else "mapping-mismatch"
                self.assertIn((expected, reason), [(gap["range"], gap["reason"]) for gap in machine["gaps"]])
                self.assertEqual(sum(edge["status"] == "supported" for edge in edges), supported)
        _, _, machine, _, _, _ = self.run_both({})
        self.assertIn((span("linked-section", RICH, 3, 0x8b, 0xe0), "unclaimed-range"),
                      [(gap["range"], gap["reason"]) for gap in machine["gaps"]])

        files, _ = fixtures.build()
        original = Elf.full(files["rich"], RICH)
        binary = fixtures.B.Elf(2)
        binary.add(b".text", 1, 6, original.section_data(original.named(b".text")), addr=0x80, offset=0x80)
        binary.add(b".fini", 1, 6, b"\xc3", addr=0x240, offset=0x240)
        binary.phdr(1, 5, 0, 0, 0x241, 0x241)
        files["rich"] = files["stripped"] = binary.build(entry=0x80)
        first = harness.normalized(harness.run(files, "producer"))
        second = harness.normalized(harness.run(files, "reconstruction"))
        self.assertEqual(first, second)
        padding = span("linked-load", RICH, 0, 0x200, 0x240)
        matching = [row["reason"] for row in first[2]["gaps"] if row["range"] == padding]
        self.assertEqual(matching, ["unclaimed-range"])

    def test_unclassified_bytes_without_exact_authored_evidence_leave_a_failed_prefix(self):
        files, _ = fixtures.build(possible=True, sites=[{"ret": 0x105, "origin": "B"}])
        without_attestation = {name: data for name, data in files.items() if name != "unclassified.json"}
        left = harness.normalized(harness.run(without_attestation, "producer"))
        right = harness.normalized(harness.run(without_attestation, "reconstruction"))
        self.assertEqual(left, right)
        self.assertIsNone(left[2]["count"])
        self.assertFalse(any(row["kind"] == "possible-transfer" for row in left[2]["records"]))

    def test_emitted_alignment_bytes_remain_in_both_coverage_views(self):
        _, _, machine, _, _, _ = self.run_both({"assembler_align": True})
        self.assertIn(span("object-section", "a/fixture/callees.o", 2, 0, 0x21), machine["coverage"])
        self.assertIn(span("linked-section", RICH, 3, 0xe0, 0x101), machine["coverage"])

    def test_text_projection_excludes_debug_content_and_keeps_native_lines(self):
        raw, _ = fixtures.build()
        elf = Elf.full(raw["caller.o"], "a/fixture/caller.o")
        assembly = b'.text\n.loc 1 7\n.section .debug_info\n.byte 0x99\n.text\nret\n'
        listing = b'    2              \t.loc 1 7\n    4 0000 99       \t.byte 0x99\n    6 008a C3       \tret\n'
        code_listing, code_assembly, recorded = project_assembly(elf, listing, assembly)
        self.assertEqual(code_assembly.splitlines(), [b".text", b"", b"", b"", b".text", b"ret"])
        self.assertEqual(recorded["listingLines"], [3])
        self.assertEqual(recorded["assemblyLines"], [1, 5, 6])
        self.assertEqual([row[2:4] for row in machine_reader.listing_rows(elf, code_listing, code_assembly)[2]],
                         [[3, 6]])

    def test_no_pair_checks_the_predecessor_without_guessing_a_call(self):
        for case, options in POSSIBLE.items():
            with self.subTest(case=case):
                _, dwarf, machine, edges, _, dispositions = self.run_both({
                    **options, "possible": True, "sites": [{"ret": 0x105, "origin": "B"}],
                })
                self.assertFalse(edges)
                row, = (row for row in machine["records"] if row["instruction"]["offset"] == "0x105")
                self.assertEqual((row["kind"], row["return"], row["target"]),
                                 ("possible-transfer", None, None))
                self.assertEqual(row["reasonCodes"], ["unsupported-encoding"])
                self.assertEqual(len(bytes.fromhex(row["linkedBytes"])), 2)
                self.assertEqual(affected(dispositions, row)["reasons"], ["unsupported-encoding"])
                self.assertEqual(affected(dispositions, dwarf["records"][0])["reasons"],
                                 [{"possible-gap": "coverage-gap", "possible-failed": "dependency-unavailable"}
                                  .get(case, "missing-machine-record")])
                if case == "possible-failed":
                    self.assertIsNone(machine["count"])
                    self.assertTrue(machine["errors"])
                if case == "possible-gap":
                    self.assertIn("gap-3b91cb7248cd593329ec8b3347da63177be2a3d3703903985ed437c455e84920",
                                  [row["id"] for row in machine["gaps"]])
                    self.assertFalse(any(gap["range"]["axis"] == "object-section" and
                                         gap["reason"] == "unlisted-range" for gap in machine["gaps"]))

    def test_possible_transfer_at_instruction_105_retains_an_unproved_edge_without_singleton_coverage(self):
        for split in (False, True):
            files, _ = fixtures.build(selected_geometry=True, possible=True, split_contribution=split,
                                      sites=[{"pc": 0x105, "origin": "B"}])
            checks = []
            for mode, reader, name in (("producer", machine_reader, "reconcile"),
                                       ("reconstruction", recon_machine, "reconstruct")):
                with self.subTest(split=split, mode=mode):
                    with patch.object(reader, "covered", wraps=reader.covered) as coverage, \
                            patch.object(harness, name, wraps=getattr(harness, name)) as pair:
                        _, dwarf_doc, machine_doc, edges, _, _ = harness.run(files, mode)
                    coverage.assert_not_called()
                    row, = dwarf_doc["records"]
                    self.assertEqual(row["instruction"]["decoded"], "0x105")
                    self.assertIsNone(row["return"])
                    possible, = (r for r in machine_doc["records"] if r["kind"] == "possible-transfer")
                    self.assertEqual(possible["instruction"]["offset"], "0x105")
                    self.assertIsNone(possible["return"])
                    edge, = edges
                    self.assertEqual((edge["dwarf"], edge["machine"], edge["status"], edge["reasons"]),
                                     (row["id"], possible["id"], "unproved", ["unsupported-encoding"]))

                    # Use the actual instruction boundaries and owner passed into this join.
                    boundaries, = pair.call_args.kwargs["covered"].args
                    proof = pair.call_args.args[3][row["id"]]
                    checks.append((reader, boundaries, row, proof))

            for fault in (None, machine_reader, recon_machine):
                for reader, boundaries, row, proof in checks:
                    with self.subTest(split=split, fault=fault, reader=reader):
                        if reader is fault:
                            boundaries = boundaries | {0x105: replace(boundaries[0x105], kind=None)}
                        self.assertIs(reader.covered(boundaries, row, proof), reader is fault)


class SameLinkSourceGraphTest(unittest.TestCase):
    def test_machine_inspection_binds_caller_control_without_typed_scope(self):
        graph = Graph(identities={role: {"files": []} for role in ("machine", "dwarf")})
        work = {name: aid("work/" + name) for name in (
            "rich", "stripped", "caller.o", "callees.o", "link.map", "caller.s", "callees.s",
            "caller.lst", "callees.lst",
        )}
        base = {path: aid("base/" + path) for path in (
            replay.CONTROL, replay.OBSERVED, replay.PROFILE, replay.PACKAGES,
        )}
        external = {key: aid("external/" + key) for key in ("inventory", "receipt", "scope", "ranges")}
        inputs = replay.HistoricalInputs(Path("."), {}, {}, {})
        context = (inputs, {}, {}, {}, {}, {(cell, "measured"): {} for cell in replay.CELLS}, {}, {})
        history = graph, {}, work, base, external, [], []
        scratch = Path("build/tmp")
        scratch.mkdir(parents=True, exist_ok=True)
        with (
            TemporaryDirectory(dir=scratch) as temp,
            patch.object(replay, "history_graph", return_value=history),
            patch.object(replay, "environment", return_value=("revision", None, None, {})),
        ):
            path = Path(temp) / "map.json"
            control = base[replay.CONTROL]
            for mode in replay.TOOLS:
                frozen, *_ = replay._frozen_mode(mode, context)
                evidence = frozen["cells"][replay.CELLS[0]]["evidence"]
                expected = sorted([*work.values(), external["ranges"], control])
                self.assertEqual(evidence["inspection"]["machine"], expected)
                self.assertEqual(evidence["checks"]["machine-census"], expected)
                self.assertIn(external["scope"], evidence["inspection"]["dwarf"])
                raw = canonical(frozen)
                path.write_bytes(raw)
                self.assertEqual(replay._load_frozen(path, digest(raw), mode, context)[0], frozen)
                evidence["inspection"]["machine"].remove(control)
                evidence["checks"]["machine-census"].remove(control)
                raw = canonical(frozen)
                path.write_bytes(raw)
                with self.assertRaisesRegex(EvidenceError, "map mode, inputs or identity differs"):
                    replay._load_frozen(path, digest(raw), mode, context)

    def test_disputed_inventory_is_not_used_as_a_capture_commitment(self):
        scratch = Path("build/tmp")
        scratch.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=scratch) as temp:
            root = Path(temp).resolve()
            original = root / "input/original"
            capture = b"authored capture"
            entries = {}
            for cell in replay.CELLS:
                relative = f"{cell}/measured/capture.json"
                path = original / "acceptance" / relative
                path.parent.mkdir(parents=True)
                path.write_bytes(capture)
                entries[relative] = [len(capture), digest(capture)]
            inventory = original / "inventory.json"
            raw = canonical(entries)
            inventory.write_bytes(raw)
            with patch.dict(replay.INVENTORIES, original=(len(raw), digest(raw))):
                self.assertEqual(replay._attempt_failures(root), {})
                inventory.write_bytes(raw + b" ")
                failures = replay._attempt_failures(root)
                self.assertEqual(set(failures), set(replay.CELLS))
                for failure in failures.values():
                    self.assertEqual(failure["reasons"], ["artifact-mismatch"])
                    self.assertIsNone(failure["expectedCaptureSha256"])
                    self.assertEqual(failure["observedCaptureSha256"], digest(capture))
                    self.assertEqual(failure["evidence"], [])
                missing = replay.CELLS[0]
                (original / "acceptance" / missing / "measured/capture.json").unlink()
                self.assertEqual(replay._attempt_failures(root)[missing]["reasons"],
                                 ["artifact-mismatch", "missing-input"])

    def test_only_canonical_paths_and_locked_root_aliases_resolve(self):
        lock = {"runtime": {"/usr/bin/ld": {
            "/lib64/ld-linux-x86-64.so.2": "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        }}}
        self.assertEqual(link_input_path("/lib/x86_64-linux-gnu/libc.so.6", lock),
                         "/usr/lib/x86_64-linux-gnu/libc.so.6")
        self.assertEqual(link_input_path("/lib64/ld-linux-x86-64.so.2", lock),
                         "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
        self.assertEqual(link_input_path("/lookalike/libc.so.6", lock), "/lookalike/libc.so.6")
        with self.assertRaises(EvidenceError):
            link_input_path("//usr/lib/libc.so.6", lock)

    def test_supplement_requires_one_regular_exact_archive_member(self):
        payload = b"authored archive identity"

        def archive(entries):
            result = BytesIO()
            with tarfile.open(fileobj=result, mode="w") as package:
                for name, kind, data in entries:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.size = len(data)
                    package.addfile(member, BytesIO(data))
            return result.getvalue()

        member = ("./" + supplement.MEMBER_PATH, tarfile.REGTYPE, payload)
        with patch.object(supplement, "MEMBER_SIZE", len(payload)), patch.object(
                supplement, "MEMBER_SHA256", digest(payload)):
            self.assertEqual(supplement.read_member(archive([member])), payload)
            with self.assertRaises(supplement.MissingMember):
                supplement.read_member(archive([]))
            for entries in ([member, member], [("foo/" + member[0], tarfile.REGTYPE, payload)],
                            [(member[0], tarfile.LNKTYPE, b"")], [(member[0], tarfile.REGTYPE, b"z" * len(payload))]):
                with self.subTest(entries=entries), self.assertRaises(EvidenceError):
                    supplement.read_member(archive(entries))
            changed = (member[0], member[1], b"z" * len(payload))
            for entries, missing_other, status, reasons in (
                ([], False, "unavailable", ["missing-input"]),
                ([changed], False, "fail", ["artifact-mismatch"]),
                ([changed], True, "fail", ["artifact-mismatch", "missing-input"]),
            ):
                with self.subTest(status=status, reasons=reasons):
                    with patch.object(supplement, "package_member",
                                      side_effect=lambda *_: ("signed/packages/authored.deb",
                                                              supplement.read_member(archive(entries)))):
                        value, fault = supplement.check_member(None, None)
                    self.assertIsNone(value)
                    graph = Graph()
                    guest = supplement.GUEST_PATH
                    self.assertIsNone(graph.bind_link_input(guest, guest, {}, {guest: fault}))
                    if missing_other:
                        graph.bind_link_input("/unavailable", "/unavailable", {}, {})
                    evidence = [graph.add("fixture/link.map", f"LOAD {guest}\n".encode(), "link-map")]
                    self.assertEqual(graph.link_check(evidence), {
                        "kind": "graph", "status": status, "evidence": evidence, "reasons": reasons,
                    })


class SameLinkSourceTest(unittest.TestCase):
    def setUp(self):
        self.d1 = typed(LOCATORS[0], "0x105")
        self.d2 = typed(LOCATORS[1], "0x10a")
        self.m1 = machine(LOCATORS[2], "0x100", "0x105", "0x160")
        self.m2 = machine(LOCATORS[3], "0x105", "0x10a", "0x180")
        self.returns = [
            machine(["linked", RICH, 3, hex(va - 0x80)], hex(va), None, None, "return",
                    ("unsupported-transfer",))
            for va in (0x10a, 0x160, 0x180)
        ]
        self.typed = [self.d1, self.d2]
        self.machine = [self.m1, self.m2, *self.returns]
        self.facts = {r["id"]: FACTS for r in self.typed + self.machine}
        for row in self.d2, self.m2:
            self.facts[row["id"]] = Facts((5, 1), OWNER, 0x180, True, FACTS.extent, (RICH,))

    def join(self, typed_rows=None, machine_rows=None, *, failed=False, unavailable=False, covered=True):
        typed_doc = None if unavailable else docs("dwarf", self.typed if typed_rows is None else typed_rows,
                                                    failed=failed)
        machine_doc = docs("machine", self.machine if machine_rows is None else machine_rows)
        def coverage(*_):
            return covered
        output = reconcile(SUBJECT, typed_doc, machine_doc, self.facts, covered=coverage)
        self.assertEqual(output, reconstruct(SUBJECT, typed_doc, machine_doc, self.facts, covered=coverage))
        return output

    def test_canonical_control_and_closed_parsing(self):
        identities = [
            {"id": role, "name": role, "kind": kind, "version": "1", "files": ["a/fixture/" + role]}
            for role, kind in (("dwarf", "dwarf-reader"), ("machine", "machine-decoder"), ("producer", "producer"))
        ]
        files = {"a/fixture/" + role: {"bytes": 1, "sha256": digest(role[0].upper().encode())}
                 for role in ("dwarf", "machine", "producer")}
        producer = identity(identities[2], files)
        self.assertEqual(producer, "9a95ef8d67b5272398507d8449eb571313d5f02b1b2238b9343a61a54257961a")
        subject = ["fixture", "empty"]
        for role, key, length, sha, expected in (
            ("dwarf", RICH, 463, "00390cffe26aabec8f92c49d9f60283b7b82fc31ec4883753625a2500c9be230",
             "5ed5ed44bbe2cbf508d2a8889474e3d21dda8eaf75ddfccfd9e1afdbbae5e5e4"),
            ("machine", "a/fixture/caller.o", 469, "06c80d5dc1dd6eb02d60c1d58a17d3f12a4d655a901733fba00c83f06db5e084",
             "9d2e42225e2326c7a3203564deed158488e85b900a93f3bd5b237929625d1bcf"),
        ):
            reader = identity(identities[role == "machine"], files)
            raw = canonical(census(subject, role, reader, producer, POLICY, [key], []))
            self.assertEqual((len(raw), digest(raw)), (length, sha))
            self.assertEqual(source_id(subject, reader, producer, POLICY, role, raw), "oracle-" + expected)
        self.assertEqual(canonical({"a": "\r\n\t\u2028"}), b'{"a":"\\u000d\\u000a\\u0009\xe2\x80\xa8"}\n')
        for raw in (b'{"a":1,"a":2}\n', b'{"a":1.0}\n', b'{}', b'{"a":-0}\n', b'{"a":"\\t"}\n'):
            with self.subTest(raw=raw), self.assertRaises(EvidenceError):
                parse(raw)
        for path in ("/x", "a//x", "a/../x", "./x", "x\x00", "a/é"):
            with self.subTest(path=path), self.assertRaises(EvidenceError):
                aid(path)
        self.assertEqual(installed_path("/usr/a_+.so"), "installed/usr/a_5f_2b.so")

    def test_adjacent_calls_and_conservation(self):
        self.assertEqual([rid(locator).split("/")[1] for locator in LOCATORS], [
            "5fed1389b68c7749d2bfb76a389186e8e35ff577540b67fc0d5088a0813e57f4",
            "a2c1ac196c24c2efd5a18294a2f79e6c7f1a787ec7f4ec82a638e4c4b650bb68",
            "965d04b34dbefcdf40764daaf9098109bbaa8ef2408724e8e2cc7a154d96dae1",
            "802dc4b4b3305d6c2ebf67f35c008cd0ec5d5b66c9805e9d010100c95642ddfd",
        ])
        edges, groups, dispositions = self.join()
        self.assertEqual([(e["instructionRva"], e["returnRva"], e["targetRva"]) for e in edges],
                         [("0x100", "0x105", "0x160"), ("0x105", "0x10a", "0x180")])
        self.assertEqual(len(groups), 5)
        self.assertEqual([r["kind"] for r in dispositions].count("census-only"), 3)
        self.assertEqual(affected(dispositions, self.d1)["kind"], "normalized")
        self.assertEqual(affected(dispositions, self.m1)["kind"], "deduplicated")
        with self.assertRaisesRegex(EvidenceError, "duplicate-record"):
            self.join(typed_rows=[self.d1, self.d1, self.d2])

    def test_ambiguous_candidate_in_each_direction(self):
        d3 = typed(["dwarf", 1, "0x0", "0x40", 72], "0x105")
        self.facts[d3["id"]] = FACTS
        edges, _, _ = self.join(typed_rows=[self.d1, self.d2, d3])
        self.assertEqual([e["reasons"] for e in edges if e["machine"] == self.m1["id"]],
                         [["ambiguous-return"], ["ambiguous-return"]])
        changed = typed(LOCATORS[0], "0x10a", "0x100")
        edges, _, _ = self.join(typed_rows=[changed])
        self.assertEqual(len(edges), 2)
        self.assertTrue(all(e["reasons"] == ["ambiguous-instruction", "ambiguous-return"] for e in edges))

    def test_bidirectional_conflicts_survive_failed_prefix(self):
        left = typed(LOCATORS[0], "0x105", "0x100")
        for instruction, following in (("0x101", "0x105"), ("0x100", "0x106")):
            right = typed(LOCATORS[1], following, instruction)
            self.facts[right["id"]] = FACTS
            for failed in (False, True):
                with self.subTest(instruction=instruction, return_pc=following, failed=failed):
                    edges, _, dispositions = self.join(typed_rows=[left, right], failed=failed)
                    self.assertTrue(all(e["status"] == "conflict" and e["owner"] is None for e in edges))
                    self.assertIn("coordinate-conflict", affected(dispositions, right)["reasons"])
                    if failed:
                        self.assertTrue(all("dependency-unavailable" in e["reasons"] for e in edges))

    def test_changed_target_and_unproved_census_variants(self):
        self.facts[self.d1["id"]], self.facts[self.d2["id"]] = self.facts[self.d2["id"]], self.facts[self.d1["id"]]
        edges, _, dispositions = self.join()
        self.assertEqual([e["reasons"] for e in edges], [["target-mismatch"], ["target-mismatch"]])
        self.assertEqual(sum(row["kind"] == "unresolved" for row in dispositions), 4)
        self.setUp()
        for rows, failed, unavailable, expected in (
            ([self.d2], False, False, "missing-typed-record"),
            ([], False, False, "missing-typed-record"),
            ([self.d2], True, False, "dependency-unavailable"),
            ([], False, True, "dependency-unavailable"),
        ):
            edges, _, dispositions = self.join(typed_rows=rows, failed=failed, unavailable=unavailable)
            self.assertEqual(affected(dispositions, self.m1)["reasons"], [expected])
            if failed:
                self.assertEqual(edges[0]["reasons"], ["dependency-unavailable"])
                self.assertIsNone(edges[0]["instructionRva"])
        unresolved = deepcopy(self.d2)
        unresolved["return"].update(form=0x29, encodedForm=0x29, raw="ff", decodedKind="unresolved", decoded=None)
        unresolved["reasonCodes"] = ["unsupported-form"]
        edges, _, dispositions = self.join(typed_rows=[unresolved])
        self.assertFalse(edges)
        self.assertEqual(affected(dispositions, self.m1)["reasons"], ["coverage-gap"])
        self.assertEqual(affected(dispositions, self.m2)["reasons"], ["coverage-gap"])

    def test_no_pair_and_gap_identifier(self):
        other = machine(LOCATORS[3], "0x105", None, None, "possible-transfer", ("unsupported-encoding",))
        for covered, expected in ((True, "missing-machine-record"), (False, "coverage-gap")):
            edges, _, dispositions = self.join(typed_rows=[self.d1], machine_rows=[other], covered=covered)
            self.assertFalse(edges)
            self.assertEqual(affected(dispositions, self.d1)["reasons"], [expected])
            self.assertEqual(affected(dispositions, other)["reasons"], ["unsupported-encoding"])
        hole = span("linked-section", RICH, 3, 0x84, 0x85)
        self.assertEqual(gap_rows("machine", [(hole, "unclaimed-range")]), [
            {"range": hole, "count": None, "reason": "unclaimed-range",
             "id": "gap-3b91cb7248cd593329ec8b3347da63177be2a3d3703903985ed437c455e84920"}
        ])
        self.assertEqual(len(gap_rows("machine", [(hole, "inspection-failed"), (hole, "unsupported-unit")])), 2)
        self.assertEqual(coalesce([hole, hole, span("linked-section", RICH, 3, 0x85, 0x86)]),
                         [span("linked-section", RICH, 3, 0x84, 0x86)])

    def test_actual_dwarf_readers_preserve_native_width_and_failure(self):
        raw = typed_elf()
        elf = Elf.full(raw, RICH)
        primary = inspect_dwarf(elf, b"caller", [RICH])
        secondary = reconstruct_dwarf(elf, raw, b"caller", [RICH])
        self.assertEqual(primary, secondary)
        rows, _, ranges, gaps, errors, inventory = primary
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["return"]["decoded"], "0x105")
        self.assertEqual(rows[0]["return"]["raw"], "0501000000000000")
        self.assertEqual([row[1] for row in inventory[0][2]], [1, 2, 3])
        self.assertEqual(ranges[0]["start"], "0x0")
        self.assertFalse(gaps or errors)

        raw = typed_elf(unresolved=True)
        elf = Elf.full(raw, RICH)
        unresolved = inspect_dwarf(elf, b"caller", [RICH])
        self.assertEqual(unresolved, reconstruct_dwarf(elf, raw, b"caller", [RICH]))
        rows, _, _, gaps, errors, _ = unresolved
        self.assertEqual((rows[0]["return"]["raw"], rows[0]["return"]["decodedKind"],
                          rows[0]["return"]["decoded"]), ("ff", "unresolved", None))
        self.assertFalse(errors or gaps)

        raw = typed_elf(unsupported_unit=True)
        rows, _, ranges, gaps, errors, _ = inspect_dwarf(Elf.full(raw, RICH), b"caller", [RICH])
        self.assertEqual([reason for _, reason in gaps], ["inspection-failed", "unsupported-unit"])
        self.assertEqual(errors[0]["reason"], "unsupported-unit")
        self.assertFalse(rows or ranges)

    def test_typed_parent_origin_and_flag_mutations_keep_original_rows(self):
        for options, reason in (
            ({"parent_tag": "lexical_block"}, "nested-parent"),
            ({"parent_tag": "inlined_subroutine"}, "nested-parent"),
            ({"parent_tag": "variable"}, "wrong-parent"),
            ({"origin": False}, "missing-origin"),
            ({"tail": 1}, "tail-call"),
            ({"tail": 2}, "unsupported-form"),
        ):
            with self.subTest(options=options):
                raw = typed_elf(**options)
                elf = Elf.full(raw, RICH)
                left = inspect_dwarf(elf, b"caller", [RICH])
                right = reconstruct_dwarf(elf, raw, b"caller", [RICH])
                self.assertEqual(left, right)
                self.assertEqual(len(left[0]), 1)
                self.assertIn(reason, left[0][0]["reasonCodes"])
                self.assertEqual(left[0][0]["return"]["decoded"], "0x105")

    def test_cli_rejects_unconfined_and_nonexistent_inputs(self):
        command = [sys.executable, "-B", "-m", "oracle.call_pairs.same_link_source"]
        help_text = subprocess.run([*command, "--help"], check=True, capture_output=True, text=True).stdout
        self.assertIn("seal,run,verify,compare", help_text)
        scratch = Path("build/tmp")
        scratch.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=scratch) as temporary:
            root_dir = Path(temporary)
            output = root_dir / "result"
            for root in ("oracle", "build/../oracle", str(root_dir / "missing")):
                result = subprocess.run([*command, "run", "--inputs", root, "--mode", "producer",
                                         "--map", str(root_dir / "map.json"), "--map-sha256", POLICY,
                                         "--out", str(output)], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                if root in ("oracle", "build/../oracle"):
                    self.assertFalse(output.exists())
            failures = [parse(path.read_bytes()) for path in output.iterdir()]
            self.assertEqual(len(failures), 4)
            for failure in failures:
                self.assertEqual(failure["provider"], "call-pair-same-link-failure-v1")
                self.assertEqual(failure["reasons"], ["missing-input"])
                self.assertNotIn("attemptId", failure)

    def test_relocation_effect_and_decoder_projection(self):
        def rel(start, width):
            return {"offset": hex(start), "writeBytes": width}
        rows = [rel(0x7c, 4), rel(0x84, 4), rel(0x74, None), rel(0x85, 4)]
        self.assertEqual(intersect_relocations(rows, 0x80, 0x85), rows[1:3])
        self.assertEqual(intersect_relocations(rows, 0x85, 0x8a), [rows[1], rows[3]])
        self.assertEqual(classify(bytes.fromhex("66e800000000"), "call"), "other-call")
        self.assertEqual(classify(bytes.fromhex("ffd0"), "call"), "indirect-call")
        self.assertEqual(classify(bytes.fromhex("ffe0"), "jmp"), "indirect-jump")
        self.assertEqual(classify(bytes.fromhex("c7f800000000"), "xbegin"), "conditional-transfer")
        self.assertEqual(classify(bytes.fromhex("0f05"), "syscall"), "other-transfer")
        raw = bytes.fromhex("e85b000000e876000000c3")
        view = ProjectedBytes.from_bytes(b"debug" + raw + b"typed", [[5, 5 + len(raw)]])
        with self.assertRaisesRegex(ValueError, "unauthorized-access"):
            view.read(4, 2)
        with self.assertRaisesRegex(ValueError, "unauthorized-access"):
            view.read(5, len(raw) + 1)
        scratch = Path("build/tmp")
        scratch.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=scratch) as directory:
            observed = decode("objdump", "gnu", 0x100, view.read(5, len(raw)), Path(directory))
        self.assertEqual([(row.address, row.end) for row in observed],
                         [(0x100, 0x105), (0x105, 0x10a), (0x10a, 0x10b)])
        self.assertEqual(view.access, [(5, 5 + len(raw))])


if __name__ == "__main__":
    unittest.main()
