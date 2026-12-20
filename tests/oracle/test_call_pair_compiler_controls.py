"""Bounded reader and provenance checks without measured programs or namespaces."""

import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from oracle.call_pairs.compiler_controls.__main__ import compare_capture
from oracle.call_pairs.compiler_controls.capture import (
    DATA, file_identity, inventory, recipe, registered_control, run_logged, sandbox_command,
    selected_tools, verify_binding,
)
from oracle.call_pairs.compiler_controls.evidence import (
    Instruction, direct_calls, listing_calls, loaded_differences, placement, positive_only,
    reconcile_calls, verify_final_call, verify_twins,
)
from oracle.call_pairs.toolchain.__main__ import _BUILD, read_registration, write_new
from oracle.call_pairs.toolchain.metadata import VerificationError


FIXTURES = json.loads((DATA / "coordinate-cases.json").read_text())


class CompilerControlCoordinatesTest(unittest.TestCase):
    def test_typed_coordinates(self):
        for case in FIXTURES["cases"]:
            with self.subTest(case=case["name"]):
                calls = reconcile_calls(FIXTURES["adjacent_calls"], case["sites"])
                self.assertEqual([call.get("reason", call["status"]) for call in calls],
                                 case["expected"])
                self.assertEqual(positive_only(calls)["verified_negatives"], [])

    def test_machine_coordinates_are_independently_unique_both_ways(self):
        baseline = FIXTURES["adjacent_calls"]
        for coordinate in ("instruction_pc", "return_pc"):
            with self.subTest(coordinate=coordinate):
                calls = copy.deepcopy(baseline)
                calls[1][coordinate] = calls[0][coordinate]
                result = reconcile_calls(calls, FIXTURES["cases"][0]["sites"])
                self.assertEqual([row["reason"] for row in result], ["ambiguous machine coordinates"] * 2)

    def test_agreement_cannot_produce_reference_authority_or_negatives(self):
        for sites in (FIXTURES["cases"][0]["sites"], []):
            with self.subTest(sites=sites):
                report = positive_only(reconcile_calls(FIXTURES["adjacent_calls"], sites))
                self.assertEqual(report["local_associations"], len(sites))
                self.assertEqual(report["verified_negatives"], [])
                self.assertEqual(report["confirmatory_use"], "withheld")
                self.assertIn("unavailable", report["reference_authority"])

    def test_whole_instruction_verified_against_exact_destination(self):
        fixture = FIXTURES["whole_call"]
        original = Instruction(fixture["object_pc"], bytes.fromhex(fixture["object_bytes"]), "call", "")
        final = Instruction(fixture["final_pc"], bytes.fromhex(fixture["final_bytes"]),
                            "call", f"{fixture['destination']:x} <target>")
        successor = Instruction(fixture["return_pc"], b"\xc3", "ret", "")
        decoded, return_pc, destination = direct_calls([final, successor])[0]
        verify_final_call(original, decoded, return_pc, destination,
                          fixture["destination"], fixture["relocation"])
        with self.assertRaisesRegex(VerificationError, "linked target"):
            verify_final_call(original, decoded, return_pc, destination,
                              fixture["destination"] + 1, fixture["relocation"])
        with self.assertRaisesRegex(VerificationError, "linked target"):
            verify_final_call(original, decoded, return_pc, destination,
                              fixture["destination"], {**fixture["relocation"], "offset": 6})

    def test_no_reconstruction_when_next_instruction_missing(self):
        with self.assertRaisesRegex(VerificationError, "no following instruction"):
            direct_calls([Instruction(256, b"\xe8\x00\x00\x00\x00", "call", "105")])

    def test_listing_binds_whole_bytes_and_actual_assembly_line(self):
        fixture = FIXTURES["gnu_listing"]
        listing = "\n".join(fixture["listing"])
        assembly = "\n".join(fixture["assembly"])
        offsets = set(fixture["offsets"])
        evidence = listing_calls(listing, assembly, fixture["section"], offsets)
        self.assertEqual(evidence[4]["raw"].hex(), fixture["bytes"])
        self.assertEqual(evidence[4]["target"], fixture["target"])
        with self.assertRaisesRegex(VerificationError, "unbound"):
            listing_calls(listing, assembly.replace("target", "changed"), fixture["section"], offsets)
        with self.assertRaisesRegex(VerificationError, "missing GAS"):
            listing_calls(listing, assembly.replace(".text", ".data"), fixture["section"], offsets)

    def test_map_refuses_alternate_placement_and_output_section(self):
        fixture = FIXTURES["gnu_map"]
        text = "\n".join(fixture["map"])
        args = (fixture["object"], fixture["section"], fixture["section"])
        self.assertEqual(list(placement(text, *args)), fixture["placement"])
        with self.assertRaisesRegex(VerificationError, "ambiguous"):
            placement(text + "\n" + fixture["map"][-1], *args)
        with self.assertRaisesRegex(VerificationError, "missing section placement"):
            placement(text.replace(".text 0x0000000000000100 0x30", ".other 0x100 0x30"), *args)

    def test_full_load_detects_build_id_drift_and_projection_retains_code_drift(self):
        left = {"identity": {}, "program_headers": [], "executable_load": {},
                "allocated_sections": [{"name": ".note.gnu.build-id", "contentSha256": "a"}],
                "build_ids": ["a"], "build_id_descriptor_offset": 32,
                "loads": [{"index": 2, "bytes": 256, "normalized_sha256": "a",
                           "without_build_id_sha256": "common"}],
                "metadata": {"hasDwarf": True, "hasStaticSymbols": True}}
        right = copy.deepcopy(left)
        right["metadata"] = {"hasDwarf": False, "hasStaticSymbols": False}
        verify_twins(left, right)
        right["allocated_sections"][0]["contentSha256"] = "b"
        right["loads"][0]["normalized_sha256"] = "b"
        right["build_ids"] = ["b"]
        self.assertEqual(set(loaded_differences(left, right)), {"allocated_sections", "build_ids", "loads"})
        self.assertEqual(loaded_differences(left, right, ignore_build_id_descriptor=True), {})
        with self.assertRaisesRegex(VerificationError, "loaded semantics differ"):
            verify_twins(left, right)
        right["loads"][0]["without_build_id_sha256"] = "has data drift"
        self.assertIn("loads", loaded_differences(left, right, ignore_build_id_descriptor=True))


class CompilerControlCaptureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected, cls.pin, _ = read_registration()
        cls.control = registered_control(cls.pin)

    def setUp(self):
        scratch = _BUILD / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch, prefix="compiler-controls-test-")
        self.addCleanup(temporary.cleanup)
        self.scratch = Path(temporary.name)

    def test_matrix_uses_real_external_tools_and_one_compile_per_source_per_variant(self):
        self.assertEqual(set(self.control["drivers"]), {"clang-c", "gcc-c"})
        self.assertEqual([cell["optimization"] for cell in self.control["cells"]], ["-O0", "-O2"])
        for driver in self.control["drivers"]:
            for variant in ("measured", "capture-off", "rebuild"):
                with self.subTest(driver=driver, variant=variant):
                    steps = recipe(self.control, self.pin, self.expected, driver, "-O2", variant)
                    registered = [*self.pin["drivers"][driver], *self.pin["common_flags"], "-O2"]
                    self.assertEqual([stage[2][0] for stage in steps[:2]],
                                     [source["path"] for source in self.control["sources"]])
                    for _, args, _, _ in steps[:3]:
                        self.assertEqual(args[:len(registered)], registered)
                    self.assertEqual("-save-temps=obj" in steps[0][1], variant != "capture-off")
                    self.assertEqual(steps[3][1][0], self.expected["tools"]["/usr/bin/strip"])

    def test_assembler_trace_rejects_mode_drift_and_host_substitution(self):
        root = self.scratch / "root"
        bin_dir = root / "usr/bin"
        bin_dir.mkdir(parents=True)
        canonical = self.expected["tools"]["/usr/bin/as"]
        (bin_dir / Path(canonical).name).touch()
        (bin_dir / "as").symlink_to(Path(canonical).name)
        stage, args, inputs, outputs = recipe(self.control, self.pin, self.expected,
                                              "clang-c", "-O2", "measured")[0]
        log = f'"{canonical}" --64 -al=caller.lst -o caller.o caller.s'
        self.assertEqual(selected_tools(root, self.expected, stage, args, log, inputs, outputs)["canonical"],
                         canonical)
        with self.assertRaisesRegex(VerificationError, "actual assembly"):
            selected_tools(root, self.expected, stage, args, log.replace("caller.s", "other.s"),
                           inputs, outputs)
        (bin_dir / "as").unlink()
        (bin_dir / "as").touch()
        with self.assertRaisesRegex(VerificationError, "tool path drift"):
            selected_tools(root, self.expected, stage, args, log.replace(canonical, "/usr/bin/as"),
                           inputs, outputs)

    def test_prelaunch_rejection_never_dispatches(self):
        def prelaunch():
            raise VerificationError("receipt does not identify root")

        with patch("oracle.call_pairs.compiler_controls.capture.subprocess.run") as launch:
            result = run_logged(["bwrap", "--"], self.scratch, "check", before_launch=prelaunch)
        launch.assert_not_called()
        self.assertIsNone(result["returncode"])
        self.assertIn("receipt", result["error"])
        self.assertTrue((self.scratch / "check.result.json").is_file())

    def test_prelaunch_check_precedes_dispatch(self):
        order = []
        with patch("oracle.call_pairs.compiler_controls.capture.subprocess.run") as launch:
            launch.side_effect = lambda *args, **kwargs: (
                order.append("dispatch") or subprocess.CompletedProcess(args, 0))
            run_logged(["bwrap", "--"], self.scratch, "execute",
                       before_launch=lambda: order.append("check"))
        self.assertEqual(order, ["check", "dispatch"])

    def test_mixed_same_size_artifact_rejected_before_inspection(self):
        root = self.scratch / "root"
        work = self.scratch / "work"
        work.mkdir()
        source = work / "unit.c"
        obj = work / "unit.o"
        source.write_bytes(b"fixture")
        obj.write_bytes(b"object-a")
        steps = [("compile", ["compiler", "unit.c"], ["unit.c"], ["unit.o"])]
        logs = {}
        for kind in ("stdout", "stderr"):
            path = self.scratch / f"compile.{kind}"
            path.touch()
            logs[kind] = file_identity(path)
        result = self.scratch / "compile.result.json"
        write_new(result, {"returncode": 0, "argv": sandbox_command(root, work, steps[0][1]), "logs": logs})
        captured = {"status": "captured", "files": inventory(work), "steps": [
            {"stage": "compile", "args": steps[0][1], "inputs": {"unit.c": file_identity(source)},
             "outputs": {"unit.o": file_identity(obj)}, "result": file_identity(result)}]}
        verify_binding(self.scratch, captured, steps, root)
        obj.write_bytes(b"object-b")
        with self.assertRaisesRegex(VerificationError, "mixed build"):
            verify_binding(self.scratch, captured, steps, root)
        captured["files"] = inventory(work)
        with self.assertRaisesRegex(VerificationError, "mixed producer output"):
            verify_binding(self.scratch, captured, steps, root)

    def test_capture_comparison_rejects_identity_and_effective_flag_drift(self):
        measured = {"driver_identity": {"path": "driver"}, "bindings": {},
                    "steps": [{"stage": "compile-fixture", "tool": {
                        "canonical": "/tools/as", "identity": {"sha256": "fixture"},
                        "argv": ["/tools/as", "--64", "-al=fixture.lst", "-o", "fixture.o", "fixture.s"]}}]}
        other = copy.deepcopy(measured)
        tool = other["steps"][0]["tool"]
        tool["argv"] = ["/tools/as", "--64", "-o", "fixture.o", "/tmp/fixture.s"]
        self.assertIn("compile-fixture", compare_capture(measured, other))
        tool["argv"][1] = "--32"
        with self.assertRaisesRegex(VerificationError, "effective tool flags"):
            compare_capture(measured, other)
        tool["identity"]["sha256"] = "different fixture"
        with self.assertRaisesRegex(VerificationError, "assembler/linker identity"):
            compare_capture(measured, other)


if __name__ == "__main__":
    unittest.main()
