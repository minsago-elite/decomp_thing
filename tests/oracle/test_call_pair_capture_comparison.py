"""Offline rejection controls for the linked capture comparison."""

import copy
import hashlib
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from oracle.call_pairs.capture_comparison import audit as replay
from oracle.call_pairs.capture_comparison.audit import command_comparison, listing_text
from oracle.call_pairs.capture_comparison.collection import (
    effective_commands, tool_bindings, verify_steps,
)
from oracle.call_pairs.capture_comparison.images import compare_images, elf_records, image
from oracle.call_pairs.capture_comparison.original import (
    inventory_bytes, tree_inventory, verify_inventory, verify_original,
)
from oracle.call_pairs.capture_comparison.plan import VARIANTS, recipe
from oracle.call_pairs.compiler_controls.__main__ import call_cells
from oracle.call_pairs.compiler_controls.capture import (
    DATA, file_identity, inventory, recipe as original_recipe, registered_control, sandbox_command,
)
from oracle.call_pairs.compiler_controls.evidence import listing_calls, placement, reconcile_calls
from oracle.call_pairs.toolchain.__main__ import _BUILD, read_registration, write_new
from oracle.call_pairs.toolchain.environment import sandbox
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


def authored_command(root, work, args, *, historical=False):
    argv = [*shlex.split("bwrap --unshare-all --die-with-parent --new-session --clearenv "
                         "--cap-drop ALL --ro-bind"),
            str(root), *shlex.split("/ --proc /proc --dev /dev --tmpfs /tmp")]
    if historical:
        argv += ["--chdir", "/tmp"]
    return argv + shlex.split("--setenv PATH /usr/bin --setenv LC_ALL C --setenv TZ UTC "
                              "--setenv HOME /nonexistent --setenv TMPDIR /tmp") + [
        "--bind", str(work), "/work", "--chdir", "/work", "--", *args,
    ]


class ScratchTest(unittest.TestCase):
    def setUp(self):
        scratch = _BUILD / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=scratch, prefix="capture-comparison-test-")
        self.addCleanup(temp.cleanup)
        self.scratch = Path(temp.name)


class CommandLineTests(ScratchTest):
    def setUp(self):
        super().setUp()
        self.paths = [self.scratch / name for name in (
            "original", "manifest", "matrix", "measured_root", "measured_receipt",
            "repeat_root", "repeat_receipt")]
        self.inspection = self.scratch / "inspection"

    def invoke(self, action, *arguments):
        return subprocess.run([sys.executable, "-B", "-m", "oracle.call_pairs.capture_comparison",
                               action, *arguments], cwd=_BUILD.parent, capture_output=True,
                              text=True, check=False, timeout=10)

    def assert_unavailable(self, result, reason):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.inspection.exists())
        self.assertFalse(self.paths[2].exists())

    def test_symlinked_original_and_manifest_are_cli_errors(self):
        for index in (0, 1):
            with self.subTest(argument=self.paths[index].name):
                target = self.scratch / ("target-" + self.paths[index].name)
                if index == 0:
                    target.mkdir()
                else:
                    target.write_text("{}\n")
                self.paths[index].symlink_to(target)
                self.assert_unavailable(self.invoke("audit", *self.paths, "--inspection", self.inspection),
                                        "path must not be a symlink")
                self.paths[index].unlink()

    def test_unsafe_path_and_malformed_arguments_are_cli_errors(self):
        self.assert_unavailable(self.invoke("audit", "README.md", *self.paths[1:],
                                            "--inspection", self.inspection), "path must be under")
        self.assert_unavailable(self.invoke("audit", *self.paths, "--inspection"),
                                "expected one argument")
        loop = self.scratch / "loop"
        loop.symlink_to(loop)
        self.assert_unavailable(self.invoke("audit", *self.paths, "--inspection", loop / "inspection"),
                                "loop")

    def test_run_rejects_historical_option_before_reading_inputs(self):
        self.assert_unavailable(self.invoke("run", *self.paths, "--historical-matrix-sha256", "a" * 64),
                                "--historical-matrix-sha256 requires audit")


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

    def _retained_attempt(self, attempt=None, command_for=sandbox_command, *, original=False):
        driver, opt, stage, args, inputs, outputs, log = self._stage()
        attempt = attempt or self.scratch
        work = attempt / "work"
        work.mkdir(parents=True)
        for name in inputs + outputs:
            (work / name).write_text(f"synthetic {name}")
        root = self.scratch / "root"
        command = command_for(root, work, args)
        plan = {"driver": driver, "optimization": opt, "variant": "capture-off" if original else "off",
                "root": str(root),
                "receipt": "synthetic", "steps": [], "status": "unavailable",
                "planned_steps": [{"stage": stage, "argv": command}]}
        write_new(attempt / "plan.json", plan)
        invocation = attempt / f"{stage}.invocation.json"
        result = attempt / f"{stage}.result.json"
        (attempt / f"{stage}.stdout").touch()
        (attempt / f"{stage}.stderr").write_text(log)
        write_new(invocation, {"argv": command, "returncode": None, "start": "start"})
        write_new(result, {"argv": command, "returncode": 0, "start": "start",
                           "logs": {kind: file_identity(attempt / f"{stage}.{kind}")
                                    for kind in ("stdout", "stderr")}})
        files = inventory(work)
        created = {name: files[name] for name in outputs}
        effective = effective_commands(self.expected, driver, opt, stage, args, inputs, outputs, log)
        capture = {**plan, "status": "captured", "files": files, "steps": [{
            "stage": stage, "args": args, "inputs": {name: files[name] for name in inputs},
            "outputs": created, "created": created, "invocation": file_identity(invocation),
            "result": file_identity(result),
            "effective": effective,
        }]}
        if original:
            capture["steps"][0]["tool"] = {key: effective[-1][key]
                                           for key in ("canonical", "identity", "argv")}
        write_new(attempt / "capture.json", capture)
        return capture, [(stage, args, inputs, outputs)], root, work

    def test_original_historical_and_current_matrix_commands_use_exact_expectations(self):
        def historical(root, work, args):
            return authored_command(root, work, args, historical=True)

        def corrected_runner(root, work, args):
            prefix = sandbox(root)
            index = prefix.index("--chdir")
            return [*prefix[:index], *prefix[index + 2:], "--bind", str(work), "/work",
                    "--chdir", "/work", "--", *args]

        with patch("oracle.call_pairs.capture_comparison.collection.sandbox_command", corrected_runner):
            for title, command_for, options, wrong in (
                ("original", historical, {"original": True}, {}),
                ("original-with-current-command", authored_command, {}, {"original": True}),
                ("historical-matrix", historical, {"historical": True}, {}),
                ("current-matrix", authored_command, {}, {"historical": True}),
            ):
                with self.subTest(title=title):
                    attempt = self.scratch / title
                    capture, steps, root, work = self._retained_attempt(
                        attempt, command_for, original=options.get("original", False))
                    verify_steps(attempt, capture, steps, self.expected, root, work, **options)
                    with self.assertRaisesRegex(VerificationError, "unfrozen command"):
                        verify_steps(attempt, capture, steps, self.expected, root, work, **wrong)

    def test_altered_historical_plan_is_rejected_with_or_without_capture_agreement(self):
        for alteration in ("extra", "removed"):
            with self.subTest(alteration=alteration):
                attempt = self.scratch / alteration
                capture, steps, root, work = self._retained_attempt(
                    attempt, lambda *args: authored_command(*args, historical=True))
                plan_path = attempt / "plan.json"
                plan = json.loads(plan_path.read_text())
                argv = plan["planned_steps"][0]["argv"]
                first = argv.index("--chdir")
                if alteration == "extra":
                    argv[first:first] = ["--chdir", "/extra"]
                else:
                    del argv[first:first + 2]
                plan_path.write_text(json.dumps(plan))
                with self.assertRaisesRegex(VerificationError, "changed pre-run plan"):
                    verify_steps(attempt, capture, steps, self.expected, root, work, historical=True)
                capture["planned_steps"] = plan["planned_steps"]
                with self.assertRaisesRegex(VerificationError, "unfrozen command"):
                    verify_steps(attempt, capture, steps, self.expected, root, work, historical=True)

    def test_altered_historical_invocation_or_result_is_rejected_with_intact_plan(self):
        for field in ("invocation", "result"):
            with self.subTest(field=field):
                attempt = self.scratch / field
                capture, steps, root, work = self._retained_attempt(
                    attempt, lambda *args: authored_command(*args, historical=True))
                stage, args, _, _ = steps[0]
                path = attempt / f"{stage}.{field}.json"
                record = json.loads(path.read_text())
                record["argv"] = authored_command(root, work, args)
                path.write_text(json.dumps(record))
                capture["steps"][0][field] = file_identity(path)
                with self.assertRaisesRegex(VerificationError, "mismatched or unsuccessful invocation"):
                    verify_steps(attempt, capture, steps, self.expected, root, work, historical=True)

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

    def test_malformed_retained_steps_and_records_fail_verification(self):
        capture, steps, root, work = self._retained_attempt()
        verify_steps(self.scratch, capture, steps, self.expected, root, work)
        for value in (None, {"step": {}}, "steps", [None], ["step"]):
            with self.subTest(steps=value), self.assertRaisesRegex(VerificationError, "malformed capture ledger"):
                verify_steps(self.scratch, {**capture, "steps": value}, steps, self.expected, root, work)

        stage, *_ = steps[0]
        for name, value, reason in (
            ("plan.json", None, "expected a JSON object"),
            (f"{stage}.invocation.json", [], "expected a JSON object"),
            (f"{stage}.result.json", None, "expected a JSON object"),
            (f"{stage}.result.json", {"start": "start", "returncode": False},
             "mismatched or unsuccessful invocation"),
        ):
            with self.subTest(file=name, value=value):
                path = self.scratch / name
                original = path.read_bytes()
                if isinstance(value, dict):
                    value = {**json.loads(original), **value}
                path.write_text(json.dumps(value))
                with self.assertRaisesRegex(VerificationError, reason):
                    verify_steps(self.scratch, capture, steps, self.expected, root, work)
                path.write_bytes(original)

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

    def test_original_entry_rejects_missing_or_changed_evidence_before_replay(self):
        base = self.scratch / "original"
        base.mkdir()
        evidence = base / "run.json"
        evidence.write_bytes(b"{}\n")
        manifest = self.scratch / "manifest.json"
        manifest.write_bytes(inventory_bytes(tree_inventory(base)))
        pins = self.scratch / "pins.json"
        write_new(pins, {"inventory": file_identity(manifest), "inventory_records": 1,
                         "inventory_total_bytes": 3})
        with patch("oracle.call_pairs.capture_comparison.original.PINS", pins):
            evidence.write_bytes(b"[]\n")
            with self.assertRaisesRegex(VerificationError, "changed or unexpected original"):
                verify_original(base, manifest, self.expected, self.pin, self.control)
            evidence.unlink()
            with self.assertRaisesRegex(VerificationError, "missing, changed or unexpected original"):
                verify_original(base, manifest, self.expected, self.pin, self.control)

    def test_original_verifier_rejects_malformed_retained_containers(self):
        base = self.scratch / "original"
        manifest = self.scratch / "manifest.json"
        pins = self.scratch / "pins.json"
        cells = [name for name, _, _ in call_cells(self.control)]
        name, driver, cell = next(call_cells(self.control))
        summary = base / "inspection/summary.json"
        review = base / "inspection" / name / "cell.json"
        attempt = base / name / "measured"
        review.parent.mkdir(parents=True)
        attempt.mkdir(parents=True)
        write_new(summary, dict.fromkeys(cells, "diagnostic"))
        checkout = _BUILD.parent
        argv = [str(checkout / "oracle/call_pairs/compiler_controls/__main__.py"), "run",
                str(base), *[str(self.scratch / name) for name in ("root", "receipt", "fresh", "fresh-receipt")]]
        run = {"argv": argv, "cells": cells, "variants": replay.ORIGINAL_VARIANTS}
        bindings = tool_bindings(self.expected, self.pin, self.control, self.expected["lookup"][driver]["driver"])
        files = bindings.pop("sources")
        capture = {**bindings, "status": "captured", "driver": driver, "optimization": cell["optimization"],
                   "variant": "measured", "files": files, "root": argv[3], "receipt": argv[4]}
        reviewed = {"fixture_conclusion": "diagnostic", "attempts": {}}
        cases = (
            (None, reviewed, capture, "expected a JSON object"),
            ({**run, "argv": None}, reviewed, capture, "unexpected original invocation"),
            (run, {**reviewed, "attempts": []}, capture, "malformed original per-attempt inspection"),
            (run, reviewed, {**capture, "files": None}, "source differs"),
            (run, reviewed, {**capture, "receipt_identity": None}, "malformed original receipt"),
            (run, reviewed, {**capture, "receipt_identity": {"size": [], "sha256": "a" * 64}},
             "malformed original receipt"),
        )
        for run_data, review_data, capture_data, reason in cases:
            with self.subTest(reason=reason):
                for path, data in ((base / "run.json", run_data), (review, review_data),
                                   (attempt / "capture.json", capture_data)):
                    path.write_text(json.dumps(data))
                entries = tree_inventory(base)
                manifest.write_bytes(inventory_bytes(entries))
                pins.write_text(json.dumps({"inventory": file_identity(manifest), "inventory_records": len(entries),
                                            "inventory_total_bytes": sum(row[0] for row in entries.values()),
                                            "work_records": 0, "inspection_summary": file_identity(summary),
                                            "work_inventory_sha256": hashlib.sha256(b"{}\n").hexdigest()}))
                with patch("oracle.call_pairs.capture_comparison.original.PINS", pins):
                    with self.assertRaisesRegex(VerificationError, reason):
                        verify_original(base, manifest, self.expected, self.pin, self.control)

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


def call_image_fixture(*, descriptor_changed=False, moved_target=False):
    raw = elf_fixture()
    raw.extend(bytes(2 * 64))
    names = b"\0.note.gnu.build-id\0.text\0.data\0.bss\0.shstrtab\0.symtab\0.strtab\0"
    raw[0x340:0x340 + len(names)] = names
    struct.pack_into("<H", raw, 60, 8)  # e_shnum
    struct.pack_into("<QQ", raw, 64 + 56 + 32, 10, 10)  # executable load sizes
    struct.pack_into("<Q", raw, 0x400 + 2 * 64 + 32, 10)  # .text size
    struct.pack_into("<Q", raw, 0x400 + 5 * 64 + 32, len(names))
    raw[0x200:0x20a] = b"\xe8\x03\0\0\0\xc3\x90\x90\xc3\xc3"
    strings = b"\0caller\0target\0"
    symbols_offset = len(raw)
    strings_offset = symbols_offset + 3 * 24
    raw.extend(bytes(3 * 24) + strings)
    struct.pack_into("<IIQQQQIIQQ", raw, 0x400 + 6 * 64,
                     names.index(b".symtab"), 2, 0, 0, symbols_offset, 72, 7, 1, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", raw, 0x400 + 7 * 64,
                     names.index(b".strtab"), 3, 0, 0, strings_offset, len(strings), 0, 0, 1, 0)
    for index, name, address, size in ((1, b"caller", 0x1200, 6),
                                       (2, b"target", 0x1209 if moved_target else 0x1208, 1)):
        struct.pack_into("<IBBHQQ", raw, symbols_offset + 24 * index,
                         strings.index(name), 0x12, 0, 2, address, size)
    if descriptor_changed:
        raw[0x190] ^= 1
    return raw


class AuditVerdictTests(ScratchTest):
    def setUp(self):
        super().setUp()
        self.cell = "synthetic-O2"
        self.control = {"caller": {"name": "caller"}, "targets": [{"name": "target"}],
                        "sources": [{"path": "unit.c"}], "drivers": ["synthetic"],
                        "cells": [{"optimization": "-O2", "requires_pairs": True}]}
        self.args = SimpleNamespace(**{name: self.scratch / name for name in (
            "original", "manifest", "matrix", "measured_root", "measured_receipt", "repeat_root",
            "repeat_receipt", "inspection")}, historical_matrix_sha256=None)
        self.args.manifest.write_bytes(b"synthetic original manifest\n")
        self.args.matrix.mkdir()
        run = self.args.matrix / "run.json"
        paths = (self.args.original, self.args.manifest, self.args.matrix, self.args.measured_root,
                 self.args.measured_receipt, self.args.repeat_root, self.args.repeat_receipt)
        write_new(run, {"argv": ["oracle/call_pairs/capture_comparison/__main__.py", "run", *map(str, paths)],
                        "original": file_identity(self.args.manifest), "cells": [self.cell],
                        "variants": VARIANTS})
        run_data = run.read_bytes()
        manifest = f'{{"run.json":[{len(run_data)},"{hashlib.sha256(run_data).hexdigest()}"]}}\n'
        self.seal = hashlib.sha256(manifest.encode("ascii")).hexdigest()
        self.check_root = self.enterContext(patch.object(replay, "check_root"))
        tool = self.scratch / "inspection-tool"
        tool.touch()
        self.enterContext(patch.object(replay.shutil, "which", return_value=str(tool)))
        self.inspect_tool = self.enterContext(patch.object(replay, "run_logged", side_effect=self.tool_version))
        self.inspect_original = self.enterContext(patch.object(replay, "inspect_original"))
        self.inspect_matrix = self.enterContext(patch.object(replay, "inspect_matrix"))

    @staticmethod
    def tool_version(command, output, label):
        (output / f"{label}.stdout").write_text("synthetic inspection version\n")
        return {"returncode": 0}

    def observation(self, name, **changes):
        work = self.scratch / name
        work.mkdir()
        for twin in replay.TWINS:
            (work / twin).write_bytes(call_image_fixture(**changes))
        for name in ("unit.s", "unit.lst", "unit.o", "link.map"):
            (work / name).write_text(f"authored {name}\n")
        evidence = {"calls": [{"instruction_pc": 0x1200, "return_pc": 0x1205, "destination": 0x1208,
                               "target": "target", "linked_bytes": "e803000000"}],
                    "scope": {"local_associations": 1}, "raw_sites": [{"return_pc": 0x1205}]}
        return {"work": work, "images": {twin: image(work / twin) for twin in replay.TWINS},
                "elf": {twin: elf_records(work / twin) for twin in replay.TWINS},
                "files": inventory(work), "effective": {}, "call_evidence": evidence, "run_output": {}}

    def exercise(self, *, descriptor_changed=False, moved_target=False, missing=None, short_census=False):
        captured = self.observation("captured")
        off = self.observation("off", descriptor_changed=descriptor_changed, moved_target=moved_target)
        if short_census:
            captured["call_evidence"]["calls"].clear()

        def observe(variant):
            if variant == missing:
                raise VerificationError("authored missing attempt")
            return off if variant in {"off", "capture-off"} else captured

        self.inspect_original.side_effect = lambda args, name, effective, variant, *rest: observe(variant)
        self.inspect_matrix.side_effect = lambda args, name, driver, cell, variant, *rest, **kw: observe(variant)
        return self.audit()

    def audit(self):
        return replay.audit(self.args, {}, {}, self.control,
                            ({self.cell: dict.fromkeys(replay.ORIGINAL_VARIANTS, {})}, {}))

    def report(self):
        return json.loads((self.args.inspection / self.cell / "comparison.json").read_text())

    def assert_verdict(self, status, outcome, state, *, equal):
        summary = json.loads((self.args.inspection / "summary.json").read_text())
        self.assertEqual(summary["outcome"], outcome)
        report = self.report()
        self.assertEqual(report["outcome"]["state"], state)
        self.assertEqual(report["outcome"]["strict_equal"], dict.fromkeys(replay.TWINS, equal))
        self.assertEqual(report["verified_negatives"], [])
        self.assertEqual({"strict match across four settings": 0, "bounded stop": 1,
                          "unavailable": 2}[outcome], status)
        return report

    def test_complete_literal_match_passes(self):
        self.assert_verdict(self.exercise(), "strict match across four settings",
                            "strict match in this setting", equal=True)
        self.assertEqual(self.inspect_matrix.call_count, len(VARIANTS))
        self.assertTrue(all(not entry.kwargs["historical"] for entry in self.inspect_matrix.call_args_list))

    def test_descriptor_only_difference_is_a_bounded_stop_even_with_masked_agreement(self):
        report = self.assert_verdict(self.exercise(descriptor_changed=True), "bounded stop",
                                     "strict loaded equality failed", equal=False)
        for comparison in report["comparisons"]["TLM"]["images"].values():
            self.assertEqual(comparison["header_and_descriptor_normalized"], {})
            self.assertEqual([row["offset"] for row in comparison["file_ranges"]], [0x190])

    def test_missing_original_makes_a_strict_difference_unavailable(self):
        report = self.assert_verdict(self.exercise(descriptor_changed=True, missing="measured"),
                                     "unavailable", "unavailable", equal=False)
        self.assertIn("original same-link evidence", report["outcome"]["reason"])

    def test_missing_repeat_makes_a_strict_difference_unavailable(self):
        report = self.assert_verdict(self.exercise(descriptor_changed=True, missing="TLM-repeat"),
                                     "unavailable", "unavailable", equal=False)
        self.assertIn("independent repeat evidence unavailable", report["outcome"]["reason"])

    def test_short_machine_call_census_makes_a_literal_match_unavailable(self):
        report = self.assert_verdict(self.exercise(short_census=True), "unavailable", "unavailable", equal=True)
        self.assertEqual(report["outcome"]["reason"], "machine call census incomplete")

    def test_typed_observation_disagreement_makes_equal_images_unavailable(self):
        control = self.observation("complete")
        disagreement = copy.deepcopy(control)
        disagreement["call_evidence"]["raw_sites"][0]["return_pc"] += 1
        for variant in ("measured", "TLM", "TLM-repeat"):
            with self.subTest(variant=variant):
                self.args.inspection = self.scratch / f"inspection-{variant}"

                def observe(mode):
                    return disagreement if mode == variant else control

                self.inspect_original.side_effect = lambda args, name, effective, mode, *rest: observe(mode)
                self.inspect_matrix.side_effect = lambda args, name, driver, cell, mode, *rest, **kw: observe(mode)
                report = self.assert_verdict(self.audit(), "unavailable", "unavailable", equal=True)
                self.assertEqual(report["outcome"]["reason"],
                                 "same-link call observations differ across original, frozen run and repeat")

    def test_moved_target_makes_a_literal_difference_unavailable(self):
        report = self.assert_verdict(self.exercise(descriptor_changed=True, moved_target=True),
                                     "unavailable", "unavailable", equal=False)
        self.assertEqual(report["stable_call_comparisons"]["off"]["reason"],
                         "function placement changed: target")

    def test_historical_matrix_mode_is_selected_only_with_the_external_inventory_digest(self):
        self.args.historical_matrix_sha256 = self.seal
        self.assertEqual(self.exercise(), 0)
        self.assertEqual(self.inspect_matrix.call_count, len(VARIANTS))
        self.assertTrue(all(entry.kwargs["historical"] for entry in self.inspect_matrix.call_args_list))
        self.assertEqual(self.check_root.call_args_list, [
            call(self.args.measured_root, self.args.measured_receipt, {}),
            call(self.args.repeat_root, self.args.repeat_receipt, {}),
        ])
        summary = json.loads((self.args.inspection / "summary.json").read_text())
        self.assertEqual(summary["matrix_inventory_sha256"], self.seal)

    def test_historical_matrix_commitment_rejects_malformed_or_changed_inputs_before_inspection(self):
        self.args.historical_matrix_sha256 = self.seal.upper()
        with self.assertRaisesRegex(VerificationError, "lowercase SHA-256"):
            self.audit()
        self.args.historical_matrix_sha256 = self.seal
        with (self.args.matrix / "run.json").open("a") as stream:
            stream.write(" ")
        with self.assertRaisesRegex(VerificationError, "matrix inventory commitment differs"):
            self.audit()
        self.inspect_tool.assert_not_called()
        self.inspect_original.assert_not_called()
        self.inspect_matrix.assert_not_called()
        self.assertFalse(self.args.inspection.exists())

    def test_malformed_retained_matrix_run_is_rejected_before_inspection(self):
        path = self.args.matrix / "run.json"
        good = json.loads(path.read_text())
        for value, reason in (
            (None, "expected a JSON object"),
            ([good], "expected a JSON object"),
            ({**good, "argv": None}, "retained matrix invocation differs"),
            ({**good, "argv": {str(i): arg for i, arg in enumerate(good["argv"])}},
             "retained matrix invocation differs"),
            ({**good, "argv": [None, *good["argv"][1:]]}, "retained matrix invocation differs"),
            ({**good, "argv": [*good["argv"][:-1], []]}, "retained matrix invocation differs"),
            ({**good, "cells": None}, "matrix census or original binding drift"),
        ):
            with self.subTest(value=value):
                path.write_text(json.dumps(value))
                with self.assertRaisesRegex(VerificationError, reason):
                    self.audit()
                self.assertFalse(self.args.inspection.exists())
        self.inspect_tool.assert_not_called()
