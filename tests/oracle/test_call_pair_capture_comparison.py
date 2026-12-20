"""Offline rejection controls for the linked capture comparison."""

import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest

from oracle.call_pairs.capture_comparison.audit import command_comparison, listing_text
from oracle.call_pairs.capture_comparison.collection import (
    effective_commands, verify_steps,
)
from oracle.call_pairs.capture_comparison.images import compare_images, image
from oracle.call_pairs.capture_comparison.original import inventory_bytes, verify_inventory
from oracle.call_pairs.capture_comparison.plan import VARIANTS, recipe
from oracle.call_pairs.compiler_controls.capture import (
    DATA, file_identity, inventory, recipe as original_recipe, registered_control, sandbox_command,
)
from oracle.call_pairs.compiler_controls.evidence import listing_calls, placement, reconcile_calls
from oracle.call_pairs.toolchain.__main__ import _BUILD, read_registration, write_new
from oracle.call_pairs.toolchain.metadata import VerificationError
from oracle.elf_oracle import VerificationError as ElfVerificationError


def elf_fixture(section_table=0x400):
    """A miniature ET_DYN image with independent header, RX and RW mapped ranges."""
    names = b"\x00.note.gnu.build-id\x00.text\x00.data\x00.bss\x00.shstrtab\x00"
    raw = bytearray(section_table + 6 * 64)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIQQQIHHHHHH", raw, 0, ident, 3, 62, 1, 0x1200, 64,
                     section_table, 0, 64, 56, 3, 64, 6, 5)
    for index, (flags, offset, va, length, mem) in enumerate(
        ((4, 0, 0, 0x1c0, 0x1c0), (5, 0x200, 0x1200, 4, 4), (6, 0x300, 0x2300, 4, 8))
    ):
        struct.pack_into("<IIQQQQQQ", raw, 64 + index * 56, 1, flags, offset, va, va, length, mem, 0x100)
    note = struct.pack("<III4s20s", 4, 20, 3, b"GNU\0", bytes(range(20)))
    raw[0x180:0x180 + len(note)] = note
    raw[0x200:0x204] = b"\x90\x90\x90\xc3"
    raw[0x300:0x304] = b"data"
    raw[0x340:0x340 + len(names)] = names
    for index, (name, kind, flags, address, offset, size, align) in enumerate((
        (b".note.gnu.build-id", 7, 2, 0x180, 0x180, len(note), 4),
        (b".text", 1, 6, 0x1200, 0x200, 4, 1),
        (b".data", 1, 3, 0x2300, 0x300, 4, 1),
        (b".bss", 8, 3, 0x2304, 0x304, 4, 1),
        (b".shstrtab", 3, 0, 0, 0x340, len(names), 1),
    ), 1):
        struct.pack_into("<IIQQQQIIQQ", raw, section_table + index * 64,
                         names.index(name), kind, flags, address, offset, size, 0, 0, align, 0)
    return raw


class ScratchTest(unittest.TestCase):
    def setUp(self):
        scratch = _BUILD / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch, prefix="capture-comparison-test-")
        self.addCleanup(temp.cleanup)
        self.scratch = Path(temp.name)


class ImageTests(ScratchTest):
    def loaded(self, raw, name):
        path = self.scratch / name
        path.write_bytes(raw)
        return image(path)

    def mutate(self, offset):
        base = elf_fixture()
        mutated = base.copy()
        mutated[offset] ^= 1
        return compare_images(self.loaded(base, "off"), self.loaded(mutated, "capture"))

    def test_code_and_data_changes_are_literal_and_survive_both_masks(self):
        for offset, name in ((0x200, ".text"), (0x300, ".data")):
            with self.subTest(section=name):
                observed = self.mutate(offset)
                self.assertFalse(observed["literal_equal"])
                self.assertTrue(observed["header_and_descriptor_normalized"])
                self.assertEqual(observed["file_ranges"][0]["offset"], offset)
                self.assertIn({"kind": "allocated-section", "name": name},
                              observed["file_ranges"][0]["regions"][0])

    def test_descriptor_change_is_a_loaded_difference_even_when_masked_view_agrees(self):
        observed = self.mutate(0x190)
        self.assertFalse(observed["literal_equal"])
        self.assertTrue(observed["header_normalized"])
        self.assertEqual(observed["header_and_descriptor_normalized"], {})
        self.assertIn({"kind": "GNU-build-ID-descriptor"}, observed["file_ranges"][0]["regions"][0])

    def test_a_changed_note_header_is_rejected(self):
        for offset in (0x180, 0x184, 0x188):
            with self.subTest(offset=offset):
                raw = elf_fixture()
                raw[offset] ^= 1
                with self.assertRaises((VerificationError, ElfVerificationError)):
                    self.loaded(raw, "note")

    def test_an_image_truncated_by_one_byte_is_rejected(self):
        with self.assertRaises((VerificationError, ElfVerificationError)):
            self.loaded(elf_fixture()[:-1], "truncated")

    def test_e_shoff_is_mapped_and_a_file_tail_has_its_own_classification(self):
        before = self.loaded(elf_fixture(), "off")
        after = self.loaded(elf_fixture(0x480) + b"extra", "capture")
        observed = compare_images(before, after)
        self.assertFalse(observed["literal_equal"])
        self.assertEqual(observed["header_normalized"], {})
        self.assertEqual(observed["header_fields"]["sectionHeaderOffset"], [0x400, 0x480])
        self.assertEqual(observed["file_ranges"][0]["regions"][0][0],
                         {"kind": "ELF-header", "field": "e_shoff"})
        self.assertIn({"kind": "absent"}, observed["file_ranges"][-1]["regions"][0])

    def test_file_only_change_does_not_break_loaded_equality(self):
        observed = self.mutate(0x360)
        self.assertTrue(observed["literal_equal"])
        self.assertTrue(observed["file_ranges"])

    def test_zero_fill_and_permission_changes_remain_visible(self):
        for offset in (64 + 2 * 56 + 4, 64 + 2 * 56 + 40):
            with self.subTest(offset=offset):
                comparison = self.mutate(offset)
                self.assertFalse(comparison["literal_equal"])
                self.assertIn("program_headers", comparison["literal_differences"])


class ProvenanceTests(ScratchTest):
    @classmethod
    def setUpClass(cls):
        cls.expected, cls.pin, _ = read_registration()
        cls.control = registered_control(cls.pin)

    def test_frozen_matrix_keeps_the_genuine_capture_off_recipe(self):
        self.assertEqual(tuple(VARIANTS), ("off", "T", "L", "M", "TL", "TM", "LM", "TLM", "TLM-repeat"))
        for driver in self.control["drivers"]:
            for opt in self.pin["optimizations"]:
                args = self.control, self.pin, self.expected, driver, opt
                self.assertEqual(recipe(*args, "off"), original_recipe(*args, "capture-off"))
                self.assertEqual(recipe(*args, "TLM"), recipe(*args, "TLM-repeat"))
                for variant in VARIANTS:
                    steps = recipe(*args, variant)
                    for _, argv, _, _ in steps[:2]:
                        self.assertEqual("-save-temps=obj" in argv, "T" in variant)
                        self.assertEqual(any(flag.startswith("-Wa,-al=") for flag in argv), "L" in variant)
                    self.assertEqual("-Wl,-v,-Map,link.map" in steps[2][1], "M" in variant)
        with self.assertRaises(ValueError):
            recipe(*args, "other")

    def _stage(self):
        driver, opt = "gcc-c", "-O2"
        stage, args, inputs, outputs = recipe(self.control, self.pin, self.expected, driver, opt, "off")[0]
        frontend, assembler, _ = self.expected["lookup"][driver]["dispatch"][opt]
        found = f"{frontend} -O2 -o /tmp/unit.s {inputs[0]}\n{assembler} --64 -o {outputs[0]} /tmp/unit.s\n"
        return driver, opt, stage, args, inputs, outputs, found

    def test_wrong_actual_assembly_breaks_producer_consumer_binding(self):
        driver, opt, stage, args, inputs, outputs, log = self._stage()
        effective_commands(self.expected, driver, opt, stage, args, inputs, outputs, log)
        log = log.replace("/tmp/unit.s\n", "/tmp/other.s\n")
        with self.assertRaisesRegex(VerificationError, "consume"):
            effective_commands(self.expected, driver, opt, stage, args, inputs, outputs, log)

    def test_changed_effective_flags_are_rejected(self):
        driver, opt, stage, args, inputs, outputs, log = self._stage()
        base = effective_commands(self.expected, driver, opt, stage, args, inputs, outputs, log)
        change = effective_commands(self.expected, driver, opt, stage, args, inputs, outputs,
                                    log.replace("--64", "--32"))
        with self.assertRaisesRegex(VerificationError, "flags"):
            command_comparison({stage: base}, {stage: change}, allow_temporary_stages=False)

    def _retained_attempt(self):
        driver, opt, stage, args, inputs, outputs, log = self._stage()
        work = self.scratch / "work"
        work.mkdir()
        for name in inputs + outputs:
            (work / name).write_text(f"synthetic {name}")
        root = self.scratch / "root"
        command = sandbox_command(root, work, args)
        plan = {"driver": driver, "optimization": opt, "variant": "off", "root": str(root),
                "receipt": "synthetic", "steps": [], "status": "unavailable",
                "planned_steps": [{"stage": stage, "argv": command}]}
        write_new(self.scratch / "plan.json", plan)
        invocation = self.scratch / f"{stage}.invocation.json"
        result = self.scratch / f"{stage}.result.json"
        (self.scratch / f"{stage}.stdout").touch()
        (self.scratch / f"{stage}.stderr").write_text(log)
        write_new(invocation, {"argv": command, "returncode": None, "start": "start"})
        write_new(result, {"argv": command, "returncode": 0, "start": "start",
                           "logs": {kind: file_identity(self.scratch / f"{stage}.{kind}")
                                    for kind in ("stdout", "stderr")}})
        files = inventory(work)
        created = {name: files[name] for name in outputs}
        capture = {**plan, "status": "captured", "files": files, "steps": [{
            "stage": stage, "args": args, "inputs": {name: files[name] for name in inputs},
            "outputs": created, "created": created, "invocation": file_identity(invocation),
            "result": file_identity(result),
            "effective": effective_commands(self.expected, driver, opt, stage, args, inputs, outputs, log),
        }]}
        write_new(self.scratch / "capture.json", capture)
        return capture, [(stage, args, inputs, outputs)], root, work

    def test_mixed_artifact_cannot_reuse_a_capture_record(self):
        capture, steps, root, work = self._retained_attempt()
        verify_steps(self.scratch, capture, steps, self.expected, root, work)
        obj = work / steps[0][3][0]
        obj.write_bytes(b"x" * obj.stat().st_size)
        with self.assertRaisesRegex(VerificationError, "mixed build"):
            verify_steps(self.scratch, capture, steps, self.expected, root, work)
        capture["files"] = inventory(work)
        with self.assertRaisesRegex(VerificationError, "mixed producer"):
            verify_steps(self.scratch, capture, steps, self.expected, root, work)

    def test_changed_driver_flags_and_missing_logs_are_rejected(self):
        capture, steps, root, work = self._retained_attempt()
        changed = copy.deepcopy(capture)
        changed["steps"][0]["args"].append("-O0")
        with self.assertRaisesRegex(VerificationError, "flags"):
            verify_steps(self.scratch, changed, steps, self.expected, root, work)
        (self.scratch / f"{steps[0][0]}.stderr").unlink()
        with self.assertRaisesRegex(VerificationError, "missing"):
            verify_steps(self.scratch, capture, steps, self.expected, root, work)

    def test_manifest_rejects_missing_same_size_mutation_and_symlink(self):
        base = self.scratch / "original"
        base.mkdir()
        evidence = base / "summary"
        evidence.write_bytes(b"abc")
        manifest = self.scratch / "manifest"
        expected = file_identity(evidence)
        manifest.write_bytes(inventory_bytes({"summary": [expected["size"], expected["sha256"]]}))
        commitment = file_identity(manifest)
        verify_inventory(base, manifest, commitment=commitment, count=1, total=3)
        evidence.write_bytes(b"xyz")
        with self.assertRaisesRegex(VerificationError, "changed"):
            verify_inventory(base, manifest, commitment=commitment, count=1, total=3)
        evidence.unlink()
        with self.assertRaisesRegex(VerificationError, "missing"):
            verify_inventory(base, manifest, commitment=commitment, count=1, total=3)
        evidence.symlink_to(manifest)
        with self.assertRaisesRegex(VerificationError, "regular"):
            verify_inventory(base, manifest, commitment=commitment, count=1, total=3)

    def test_listing_and_placement_require_unambiguous_contemporaneous_input(self):
        fixtures = json.loads((DATA / "coordinate-cases.json").read_text())
        listing = fixtures["gnu_listing"]
        assembly = "\n".join(listing["assembly"])
        text = "\n".join(listing["listing"])
        listing_calls(text, assembly, listing["section"], set(listing["offsets"]))
        with self.assertRaisesRegex(VerificationError, "unbound"):
            listing_calls(text, assembly.replace("target", "changed"), listing["section"],
                          set(listing["offsets"]))
        fixture = fixtures["gnu_map"]
        text = "\n".join(fixture["map"])
        args = (fixture["object"], fixture["section"], fixture["section"])
        placement(text, *args)
        with self.assertRaisesRegex(VerificationError, "ambiguous"):
            placement(text + "\n" + fixture["map"][-1], *args)

    def test_listing_text_cannot_be_attached_to_a_different_assembly(self):
        assembly = self.scratch / "unit.s"
        listing = self.scratch / "unit.lst"
        assembly.write_text(".text\n ret\n")
        listing.write_text("GAS LISTING unit.s \t page 1\n 1 \t.text\n 2 0000 C3 \tret\n")
        self.assertEqual(listing_text(assembly, listing)["lines"], 2)
        assembly.write_text(".text\n nop\n")
        with self.assertRaisesRegex(VerificationError, "disagree"):
            listing_text(assembly, listing)
        assembly.write_text(".text\n ret\n nop\n")
        with self.assertRaisesRegex(VerificationError, "omits"):
            listing_text(assembly, listing)

    def test_ambiguous_typed_coordinates_and_absent_records_stay_unproved(self):
        fixtures = json.loads((DATA / "coordinate-cases.json").read_text())
        calls = fixtures["adjacent_calls"]
        for key in ("instruction_pc", "return_pc"):
            with self.subTest(key=key):
                bad = copy.deepcopy(calls)
                bad[1][key] = bad[0][key]
                self.assertTrue(all(row["status"] == "unproved" for row in
                                    reconcile_calls(bad, fixtures["cases"][0]["sites"])))
        self.assertTrue(all(row["status"] == "unproved" for row in reconcile_calls(calls, [])))
