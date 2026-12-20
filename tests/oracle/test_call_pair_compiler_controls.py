"""Bounded reader and provenance checks without measured programs or namespaces."""

import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from elftools.common.exceptions import DWARFError, ELFError

from oracle.call_pairs.compiler_controls import __main__ as controls, capture
from oracle.call_pairs.compiler_controls.__main__ import audit_attempt, compare_capture
from oracle.call_pairs.compiler_controls.capture import (
    DATA, file_identity, inventory, recipe, registered_control, run_logged, sandbox_command,
    selected_tools, verify_binding,
)
from oracle.call_pairs.compiler_controls.evidence import (
    Instruction, direct_calls, inspect_dwarf, listing_calls, loaded_differences, placement, positive_only,
    raw_sites, reconcile_calls, verify_final_call, verify_twins,
)
from oracle.call_pairs.toolchain.__main__ import _BUILD, read_registration, receipt, write_new
from oracle.call_pairs.toolchain.metadata import VerificationError


FIXTURES = json.loads((DATA / "coordinate-cases.json").read_text())


class CompilerControlCoordinatesTest(unittest.TestCase):
    def test_authored_dwarf_call_origin_and_rejection_paths(self):
        class Attribute:
            def __init__(self, value, form="DW_FORM_flag"):
                self.value, self.form = value, form

        class Unit:
            def __init__(self, root, dies):
                self.root, self.dies = root, dies
                self.cu_offset, self.version, self.address_size = id(self), 5, 8
                self.unit_type = "DW_UT_compile"
                root.cu = self
                for die in dies:
                    die.cu = self

            def get_top_DIE(self):
                return self.root

            def __getitem__(self, key):
                return getattr(self, key)

            def iter_DIEs(self):
                return iter([self.root, *self.dies])

        class Die:
            def __init__(self, tag, name=None, attrs=None, offset=1):
                self.tag, self.offset = tag, offset
                self.attributes = dict(attrs or {})
                if name is not None:
                    self.attributes["DW_AT_name"] = Attribute(name.encode(), "DW_FORM_string")
                self.children = []

            def iter_children(self):
                return iter(self.children)

            def get_parent(self):
                return self.parent

            def get_DIE_from_attribute(self, key):
                return self.attributes[key].value

        caller_root = Die("DW_TAG_compile_unit", "caller.c",
                          {"DW_AT_comp_dir": Attribute(b"/work")})
        target_root = Die("DW_TAG_compile_unit", "target.c",
                          {"DW_AT_comp_dir": Attribute(b"/work")})
        caller = Die("DW_TAG_subprogram", "caller", {
            "DW_AT_external": Attribute(1), "DW_AT_declaration": Attribute(0),
            "DW_AT_low_pc": Attribute(0x1000, "DW_FORM_addr"),
            "DW_AT_high_pc": Attribute(0x20, "DW_FORM_data4"),
        }, 10)
        declaration = Die("DW_TAG_subprogram", "target", {
            "DW_AT_external": Attribute(1), "DW_AT_declaration": Attribute(1),
        }, 11)
        target = Die("DW_TAG_subprogram", "target", {
            "DW_AT_external": Attribute(1), "DW_AT_declaration": Attribute(0),
            "DW_AT_low_pc": Attribute(0x2000, "DW_FORM_addr"),
            "DW_AT_high_pc": Attribute(0x10, "DW_FORM_data4"),
        }, 20)
        site = Die("DW_TAG_call_site", attrs={
            "DW_AT_call_pc": Attribute(0x1005, "DW_FORM_addr"),
            "DW_AT_call_return_pc": Attribute(0x100a, "DW_FORM_addr"),
            "DW_AT_call_origin": Attribute(declaration, "DW_FORM_ref4"),
        }, offset=12)
        caller.children, site.parent, declaration.parent = [site], caller, caller_root
        target.parent = target_root
        caller_unit = Unit(caller_root, [caller, declaration, site])
        target_unit = Unit(target_root, [target])

        class Dwarf:
            def iter_CUs(self):
                return iter([caller_unit, target_unit])

        class Elf:
            def has_dwarf_info(self, strict=False):
                return True

            def get_dwarf_info(self):
                return Dwarf()

        control_caller = {"name": "caller", "unit": "caller.c"}
        control_target = {"name": "target", "unit": "target.c"}
        bindings = {"caller": (0x1000, 0x20), "target": (0x2000, 0x10)}
        sites, _, parent = raw_sites(Elf(), control_caller, [control_target], bindings)
        self.assertEqual((parent, sites[0]["status"], sites[0]["origin_name"],
                          sites[0]["return_pc"]), (caller.offset, "typed", "target", 0x100a))
        machine = [{"instruction_pc": 0x1005, "return_pc": 0x100a, "target": "target"}]
        self.assertEqual(reconcile_calls(machine, sites)[0]["status"], "associated")

        def inspect():
            return inspect_dwarf(Elf(), control_caller, [control_target], bindings, machine)

        self.assertEqual(sites[0]["definition_die"], target.offset)
        duplicate = copy.copy(target)
        duplicate.offset += 1
        with patch.object(target_unit, "dies", [target, duplicate]):
            ambiguous = inspect()
        self.assertIn("ambiguous concrete DWARF subprogram", ambiguous["dwarf_error"])
        self.assertEqual(ambiguous["calls"][0]["status"], "unproved")
        self.assertEqual(ambiguous["scope"]["verified_negatives"], [])

        with patch.object(caller, "children", []), patch.object(caller_unit, "dies", [caller, declaration]):
            empty = inspect()
        self.assertIsNone(empty["dwarf_error"])
        self.assertEqual(empty["calls"][0]["reason"], "missing typed call-site record")
        self.assertEqual(empty["calls"][0]["status"], "unproved")
        self.assertEqual(empty["scope"]["verified_negatives"], [])
        for error in (DWARFError, ELFError, OSError):
            with self.subTest(failure=error), patch.object(
                    site, "get_DIE_from_attribute", side_effect=error("fixture DWARF failure")):
                failed = inspect()
                self.assertEqual(failed["dwarf_error"], "fixture DWARF failure")
                self.assertEqual(failed["calls"][0]["reason"],
                                 "DWARF inspection unavailable: fixture DWARF failure")
                self.assertEqual(failed["calls"][0]["status"], "unproved")
                self.assertEqual(failed["scope"]["verified_negatives"], [])

        mutations = {
            "tag": lambda: setattr(site, "tag", "DW_TAG_GNU_call_site"),
            "tail": lambda: site.attributes.__setitem__("DW_AT_call_tail_call", Attribute(1)),
            "parent": lambda: setattr(site, "parent", caller_root),
            "declaration": lambda: declaration.attributes.__setitem__("DW_AT_declaration", Attribute(0)),
            "compilation unit": lambda: setattr(declaration, "cu", target_unit),
            "external status": lambda: declaration.attributes.__setitem__("DW_AT_external", Attribute(0)),
            "target identity": lambda: declaration.attributes["DW_AT_name"].__setattr__("value", b"other"),
        }
        for label, mutate in mutations.items():
            with self.subTest(mutation=label):
                site.tag = "DW_TAG_call_site"
                site.parent = caller
                site.attributes.pop("DW_AT_call_tail_call", None)
                declaration.attributes["DW_AT_declaration"] = Attribute(1)
                declaration.attributes["DW_AT_external"] = Attribute(1)
                declaration.attributes["DW_AT_name"].value = b"target"
                declaration.cu = caller_unit
                mutate()
                rejected, _, _ = raw_sites(Elf(), control_caller, [control_target], bindings)
                association = reconcile_calls(machine, rejected)
                self.assertNotEqual(rejected[0]["status"], "typed")
                self.assertEqual(association[0]["status"], "unproved")
                self.assertEqual(positive_only(association)["verified_negatives"], [])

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

    def fixture_root(self):
        # Isolate host discovery, which can also use subprocess.run for uname.
        host = patch.object(capture, "platform")
        self.addCleanup(host.stop)
        host.start().uname.return_value._asdict.return_value = {"system": "Linux"}
        root = self.scratch / "root"
        canonical = next(path for path in self.expected["files"] if path.endswith("/clang"))
        driver = root / self.pin["drivers"]["clang-c"][0].lstrip("/")
        driver.parent.mkdir(parents=True)
        target = root / canonical.lstrip("/")
        target.parent.mkdir(parents=True)
        target.touch()
        driver.symlink_to(canonical)
        proof = self.scratch / "receipt.json"
        write_new(proof, receipt(root, self.expected))
        return root, proof

    def test_root_receipt_check_runs_at_dispatch_use_time(self):
        root, proof = self.fixture_root()
        proof.write_text("{}")
        with patch.object(capture.subprocess, "run") as launch:
            record = capture.capture_attempt(root, proof, self.expected, self.pin, self.control,
                                             "clang-c", "-O2", "rebuild", self.scratch / "attempt")
        launch.assert_not_called()
        self.assertEqual(record["status"], "unavailable")
        self.assertIn("replay receipt differs", record["error"])

    def test_audit_requires_each_redundant_registration_summary(self):
        root, proof = self.fixture_root()
        attempt = self.scratch / "attempt"
        steps = recipe(self.control, self.pin, self.expected, "clang-c", "-O2", "rebuild")
        order = []

        def dispatch(command, **kwargs):
            stage, args, _, outputs = steps[len(order) // 2]
            self.assertEqual(command, sandbox_command(root, attempt / "work", args))
            order.append(stage)
            for name in outputs:
                (attempt / "work" / name).write_text(name)
            return subprocess.CompletedProcess(command, 0)

        def check(*args):
            self.assertEqual(args, (root, proof, self.expected))
            order.append("receipt")

        def audit():
            return audit_attempt(attempt, self.scratch, root, proof, self.control, self.pin,
                                 self.expected, "clang-c", "-O2", "rebuild")

        # Only the external commands, installed root and their output readers are synthetic.
        with patch.object(capture, "check_root", side_effect=check), \
             patch.object(capture.subprocess, "run", side_effect=dispatch), \
             patch.object(capture, "selected_tools", return_value={}):
            record = capture.capture_attempt(root, proof, self.expected, self.pin, self.control,
                                             "clang-c", "-O2", "rebuild", attempt)
        self.assertEqual(order, [item for step in steps for item in ("receipt", step[0])])
        with patch.object(controls, "selected_tools", return_value={}), \
             patch.object(controls, "loaded_image", return_value={}), patch.object(controls, "verify_twins"):
            self.assertEqual(audit()[0], record)
            for field in ("signed_release", "signed_index", "required_fingerprints", "toolchain_runtime"):
                for change in ("missing", "changed"):
                    with self.subTest(field=field, change=change):
                        changed = record.copy()
                        if change == "missing":
                            del changed[field]
                        else:
                            changed[field] = type(record[field])()
                        (attempt / "capture.json").write_text(json.dumps(changed))
                        with self.assertRaisesRegex(VerificationError, field):
                            audit()
            # A numeric type change can compare equal in Python but alters the pinned JSON.
            changed = copy.deepcopy(record)
            changed["signed_release"]["size"] = float(changed["signed_release"]["size"])
            (attempt / "capture.json").write_text(json.dumps(changed))
            with self.assertRaisesRegex(VerificationError, "signed_release"):
                audit()

    def test_matching_unoptimized_cell_requires_a_completed_dwarf_inspection(self):
        control = {**self.control, "drivers": ["gcc-c"], "cells": [
            {"optimization": "-O0", "requires_pairs": False}]}
        calls = [{"instruction_pc": pc, "return_pc": pc + 5, "target": target}
                 for pc, target in ((0x100, "left"), (0x105, "right"))]
        image = dict(identity={}, program_headers=[], allocated_sections=[], executable_load={},
                     build_ids=[], build_id_descriptor_offset=None, loads=[])
        captured = dict(driver_identity={}, bindings={}, steps=[], files={})
        roots = {variant: self.scratch for variant in controls.VARIANTS}

        def attempt(*args):
            report = dict(rich_load=image, stripped_load=image)
            if args[-1] == "measured":
                report["call_evidence"] = inspect_dwarf(
                    None, control["caller"], control["targets"], {}, calls)
            return captured, report

        for index, error in enumerate((None, ELFError("bad ELF"), OSError("read failed"), DWARFError(""))):
            review = self.scratch / f"review-{index}"
            with self.subTest(error=error), patch.object(controls, "audit_attempt", side_effect=attempt), \
                 patch("oracle.call_pairs.compiler_controls.evidence.raw_sites",
                       return_value=([], False, 1), side_effect=error):
                code = controls.audit(self.scratch, review, roots, roots, control, self.pin, self.expected)
                cell = json.loads((review / "gcc-c-O0/cell.json").read_text())
                measured = cell["attempts"]["measured"]
                self.assertEqual(measured, json.loads(
                    (review / "gcc-c-O0/measured/inspection.json").read_text()))
                self.assertEqual(code, 0 if error is None else 1)
                self.assertEqual(cell["fixture_conclusion"], "diagnostic" if error is None else "withheld")
                for variant in ("capture-off", "rebuild"):
                    comparison = cell["comparisons"][variant]
                    self.assertEqual(comparison["status"], "compared")
                    self.assertFalse(any(comparison["loaded_differences"].values()))
                self.assertEqual(measured["status"], "inspected" if error is None else "unavailable")
                evidence = measured["call_evidence"]
                self.assertEqual(evidence["scope"]["verified_negatives"], [])
                self.assertEqual(evidence["dwarf_error"], None if error is None else str(error))
                reason = ("missing typed call-site record" if error is None
                          else f"DWARF inspection unavailable: {error}")
                self.assertEqual(evidence["calls"], [
                    {**call, "status": "unproved", "reason": reason} for call in calls])
                if error is not None:
                    self.assertIn(measured["reason"], cell["withheld_reasons"])

    def test_sandbox_has_one_working_directory_and_retains_isolation(self):
        command = sandbox_command(Path("/root"), Path("/attempt/work"), ["compiler", "x.c"])
        self.assertEqual(command.count("--chdir"), 1)
        self.assertEqual(command.count("--bind"), 1)
        self.assertNotIn("--share-net", command)
        self.assertEqual(command[:command.index("--setenv")], [
            "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
            "--cap-drop", "ALL", "--ro-bind", "/root", "/", "--proc", "/proc",
            "--dev", "/dev", "--tmpfs", "/tmp"])
        self.assertEqual(command[command.index("--bind"):], [
            "--bind", "/attempt/work", "/work", "--chdir", "/work", "--", "compiler", "x.c"])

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
