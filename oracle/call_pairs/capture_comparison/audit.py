"""Replay comparisons, retaining byte attribution and local call evidence."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from oracle.call_pairs.compiler_controls.__main__ import call_cells
from oracle.call_pairs.compiler_controls.capture import (
    DATA, VARIANTS as ORIGINAL_VARIANTS, file_identity, run_logged,
)
from oracle.call_pairs.compiler_controls.evidence import function_symbol, inspect_calls, loaded_function
from oracle.call_pairs.toolchain.__main__ import check_root, write_new
from oracle.call_pairs.toolchain.environment import guest_path
from oracle.call_pairs.toolchain.metadata import VerificationError, require
from oracle.elf_oracle import VerificationError as ElfVerificationError
from .collection import read_record, valid_argv, verify_steps
from .images import compare_images, elf_records, image, map_file, parts_changed, twin_check
from .original import check_record_bindings, evidence_path, inventory_bytes, tree_inventory
from .plan import VARIANTS, recipe

ERRORS = (VerificationError, ElfVerificationError, ELFError, OSError, ValueError, KeyError, IndexError)
TWINS = ("rich", "stripped")
LISTING_ROW = re.compile(r"^\s*(\d+)(?:\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+)? *\t(.*)$")


def listing_text(path, listing):
    assembly = path.read_text().splitlines()
    text = listing.read_text().splitlines()
    require(bool(text) and text[0].startswith(f"GAS LISTING {path.name} "),
            "listing header names different assembly")
    observed, truncated = set(), []
    for line in text:
        match = LISTING_ROW.match(line)
        if not match:
            continue
        number, content = int(match[1]), match[2].strip()
        require(1 <= number <= len(assembly) and number not in observed,
                "listing line is absent from assembly or duplicated")
        source = assembly[number - 1].strip()
        if source != content:
            # GAS's original default listing width truncates long source text.
            require(len(line) >= 110 and len(source) > len(content)
                    and bool(content) and source.startswith(content), "listing and assembly disagree")
            truncated.append(number)
        observed.add(number)
    require(observed == set(range(1, len(assembly) + 1)), "listing omits assembly source lines")
    return {"lines": len(assembly), "truncated_source_lines": truncated}


def retained_run_output(attempt):
    return {channel: file_identity(attempt / f"run-rich.{channel}") for channel in ("stdout", "stderr")}


def audit_artifacts(attempt, record, effective, work_names):
    for channel in ("stdout", "stderr"):
        require(file_identity(attempt / f"run-rich.{channel}") ==
                file_identity(attempt / f"run-stripped.{channel}"),
                "rich and stripped execution outputs differ")
    work = attempt / "work"
    images = {name: image(work / name) for name in TWINS}
    elf = {name: elf_records(work / name) for name in (*work_names, *TWINS)}
    twins = twin_check(images["rich"], images["stripped"])
    return {"images": images, "elf": elf, "files": record["files"], "effective": effective,
            "twins": twins, "work": work, "run_output": retained_run_output(attempt),
            "call_evidence": {}}


def audit_calls(attempt, dest, control, inspected):
    work = attempt / "work"
    listings = {}
    for source in control["sources"]:
        stem = Path(source["path"]).stem
        for name in (f"{stem}.s", f"{stem}.lst", f"{stem}.o", "link.map"):
            require(name in inspected["files"], f"missing contemporaneous evidence: {name}")
        listings[stem] = listing_text(work / f"{stem}.s", work / f"{stem}.lst")
    dest.mkdir(mode=0o700)
    evidence = inspect_calls(attempt, dest, control)
    evidence["listings"] = listings
    calls = evidence["calls"]
    forward = {str(row["instruction_pc"]): row["return_pc"] for row in calls}
    backward = {str(row["return_pc"]): row["instruction_pc"] for row in calls}
    require(len(forward) == len(calls) == len(backward)
            and all(backward[str(ret)] == int(pc) for pc, ret in forward.items()),
            "machine call coordinates are not unique in both directions")
    evidence.update(instruction_to_return=forward, return_to_instruction=backward)
    return evidence


def stable_calls(reference, compared, control):
    """Verify caller ownership, coordinate/target bytes and relocation stability in both twins."""
    calls = reference["call_evidence"]["calls"]
    bindings = {}
    with (reference["work"] / "rich").open("rb") as stream:
        elf = ELFFile(stream)
        for selection in (control["caller"], *control["targets"]):
            name = selection["name"]
            sym, section = function_symbol(elf, name)
            loaded_function(elf, sym, section)
            bindings[name] = (sym["st_value"], sym["st_size"])
    with (compared["work"] / "rich").open("rb") as stream:
        elf = ELFFile(stream)
        for name, binding in bindings.items():
            sym, section = function_symbol(elf, name)
            loaded_function(elf, sym, section)
            require((sym["st_value"], sym["st_size"]) == binding,
                    f"function placement changed: {name}")
    for twin in TWINS:
        reference_view, compared_view = reference["images"][twin], compared["images"][twin]
        candidate = compared_view.report
        a, b = [[segment for segment in view.report["semantic"]["program_headers"]
                 if segment["typeName"] == "PT_LOAD" and segment["flags"] & 5 == 5]
                for view in (reference_view, compared_view)]
        for name, (start, size) in bindings.items():
            first, second = map_file(a, start, size), map_file(b, start, size)
            require(reference_view.raw[first:first + size] == compared_view.raw[second:second + size],
                    f"linked function bytes changed: {name}")
        for row in calls:
            pc, ret, dest = (row[key] for key in ("instruction_pc", "return_pc", "destination"))
            offset = map_file(b, pc, ret - pc)
            raw = compared_view.raw[offset:offset + ret - pc]
            require(raw.hex() == row["linked_bytes"] and raw[:1] == b"\xe8"
                    and ret + int.from_bytes(raw[1:], "little", signed=True) == dest
                    and dest == bindings[row["target"]][0], "linked call bytes or destination changed")
            require(not any(rel["address"] < ret and pc < rel["address"] + rel["width"]
                            for rel in candidate["relocation_effects"]["writes"]),
                    "runtime relocation affects a call")
    return {"status": "stable", "calls": len(calls)}


def normalized_command(row):
    args = row["argv"]
    if row["role"] == "assemble":
        return ["<assembly>" if arg.endswith(".s") else arg for arg in args
                if not arg.startswith("-al=")]
    if row["role"] in {"link", "link driver"} and "-Map" in args:
        i = args.index("-Map")
        return args[:i] + args[i + 2:]
    return ["<temporary assembly>" if arg.startswith("/tmp/") and arg.endswith(".s") else arg
            for arg in args]


def command_comparison(left, right, *, allow_temporary_stages):
    changes = {}
    for stage, first in left.items():
        second = right[stage]
        def signature(rows):
            separated = {"compile", "preprocess", "preprocess+compile"}
            return [(row["role"], row["canonical"], row["identity"], normalized_command(row))
                    for row in rows if not allow_temporary_stages or row["role"] not in separated]

        require(signature(first) == signature(second),
                f"effective compiler, assembler or linker flags differ beyond capture: {stage}")
        if first != second:
            changes[stage] = [first, second]
    return changes


def elf_delta(left, right):
    return {key: parts_changed(left[key], right[key]) for key in ("sections", "symbols", "relocations")}


def compare(left, right, *, temporary_stages=False):
    return {
        "workspace": parts_changed(left["files"], right["files"]),
        "effective_argv_differences": command_comparison(left["effective"], right["effective"],
                                                        allow_temporary_stages=temporary_stages),
        "elf_differences": {name: elf_delta(left["elf"][name], right["elf"][name]) for name in right["elf"]},
        "images": {name: compare_images(left["images"][name], right["images"][name]) for name in TWINS},
        "execution_output_equal": left["run_output"] == right["run_output"],
    }


def safe_compare(left, right, temporary_stages=False):
    if not left or not right:
        return {"status": "unavailable", "reason": "required attempt is unavailable"}
    try:
        scans = compare(left, right, temporary_stages=temporary_stages)
        return {"status": "compared", **scans}
    except ERRORS as exc:
        # Byte attribution is still retained even if the commands cannot be reconciled.
        return {"status": "unavailable", "reason": str(exc),
                "images": {name: compare_images(left["images"][name], right["images"][name]) for name in TWINS},
                "elf_differences": {name: elf_delta(left["elf"][name], right["elf"][name])
                                    for name in right["elf"]}}


def features(name):
    return set() if name == "off" else set(name)


def linked_edges(observations):
    plain = VARIANTS[:-1]
    for subset in plain:
        for superset in plain:
            first, second = features(subset), features(superset)
            if first < second and len(second - first) == 1:
                edge = safe_compare(observations.get(subset), observations.get(superset),
                                    "T" in second - first)
                yield f"{subset} -> {superset}", edge_summary(edge, next(iter(second - first)))


def edge_summary(comparison, axis):
    result = {key: comparison[key] for key in ("status", "reason") if key in comparison}
    result["added"] = axis
    result["strict_equal"] = {key: value["literal_equal"] for key, value in comparison.get("images", {}).items()}
    result["image_file_ranges"] = {key: value["file_ranges"]
                                   for key, value in comparison.get("images", {}).items()}
    result["effective_changed_stages"] = sorted(comparison.get("effective_argv_differences", {}))
    result["changed_artifacts"] = sorted(comparison.get("workspace", {}))
    result["ELF_record_changes"] = {
        name: {category: sorted(rows) for category, rows in values.items()}
        for name, values in comparison.get("elf_differences", {}).items()}
    return result


def inspect_matrix(args, name, driver, cell, variant, expected, pin, control, work_names, output, *, historical):
    attempt = args.matrix / name / variant
    opt = cell["optimization"]
    root, receipt = ((args.repeat_root, args.repeat_receipt) if variant == "TLM-repeat"
                     else (args.measured_root, args.measured_receipt))
    file_identity(attempt / "capture.json")
    record = read_record(attempt / "capture.json")
    check_record_bindings(record, expected, pin, control, driver, opt, variant, original=False)
    require(record["root"] == str(root) and record["receipt"] == str(receipt)
            and record["receipt_identity"] == file_identity(receipt), "capture receipt drift")
    effective = verify_steps(attempt, record, recipe(control, pin, expected, driver, opt, variant),
                             expected, root, attempt / "work", historical=historical)
    require(all(guest_path(root, row["argv"][0]) == row["canonical"]
                for commands in effective.values() for row in commands), "effective guest tool identity drift")
    observed = audit_artifacts(attempt, record, effective, work_names)
    if variant in ("TLM", "TLM-repeat"):
        try:
            observed["call_evidence"] = audit_calls(attempt, output / f"calls-{variant}", control, observed)
        except ERRORS as exc:
            observed["call_error"] = str(exc)
    return observed


def inspect_original(args, name, expected_effective, variant, control, work_names, output):
    attempt = args.original / name / variant
    record = read_record(attempt / "capture.json")
    observed = audit_artifacts(attempt, record, expected_effective, work_names)
    retained_dir = args.original / "inspection" / name / variant
    retained = read_record(retained_dir / "inspection.json")
    require(all(observed["images"][twin].report["semantic"] == retained[f"{twin}_load"] for twin in TWINS),
            "original loaded diagnostics disagree with replay")
    if variant == "measured":
        try:
            dest = output / "calls-original"
            evidence = audit_calls(attempt, dest, control, observed)
            replayed = {key: value for key, value in evidence.items()
                        if key not in {"listings", "instruction_to_return", "return_to_instruction"}}
            require(retained["call_evidence"] == replayed,
                    "original call observations disagree with replay")
            inspections = {}
            for tool in ("objdump", "readelf"):
                label = f"{tool}-version.stdout"
                original_version = (retained_dir / label).read_bytes()
                replay_version = (dest / label).read_bytes()
                require(bool(original_version), "missing original inspection version")
                inspections[tool] = {"original": original_version.splitlines()[0].decode(),
                                     "replay": replay_version.splitlines()[0].decode(),
                                     "same_version_output": original_version == replay_version}
            observed.update(call_evidence=evidence, inspection_versions=inspections,
                            original_pyelftools=retained["pyelftools"])
        except ERRORS as exc:
            observed["call_error"] = str(exc)
    return observed


def public_observation(observed):
    record = {key: value for key, value in observed.items() if key not in {"work", "images"}}
    record["images"] = {name: view.report for name, view in observed["images"].items()}
    return record


def status_call_consistency(observations, reference, control):
    statuses = {}
    for key, observed in observations.items():
        try:
            require(bool(reference and reference["call_evidence"]), "same-link call evidence unavailable")
            statuses[key] = stable_calls(reference, observed, control)
        except ERRORS as exc:
            statuses[key] = {"status": "unavailable", "reason": str(exc)}
    return statuses


def evidence_gate(cell, control, t, repeat, comparison, consistency, original):
    if not t or not repeat or not t["call_evidence"] or not repeat["call_evidence"]:
        return "complete TLM and independent repeat evidence unavailable"
    if not original or not original["call_evidence"]:
        return "original same-link evidence could not be replayed"
    if comparison["status"] != "compared" or comparison["workspace"]:
        return "independent TLM rebuild inventory differs or is unavailable"
    if any(not result["literal_equal"] for result in comparison["images"].values()):
        return "independent TLM rebuild loaded image differs"
    current, rebuilt, retained = (attempt["call_evidence"] for attempt in (t, repeat, original))
    if current != rebuilt or current != retained:
        return "same-link call observations differ across original, frozen run and repeat"
    if any(result["status"] != "stable" for result in consistency.values()):
        return "linked call ownership, bytes or destination could not be reproduced"
    planned = len(control["targets"])
    if len(current["calls"]) != planned:
        return "machine call census incomplete"
    if cell["requires_pairs"] and (
        current["scope"]["local_associations"] != planned or len(current["raw_sites"]) != planned
    ):
        return "optimized typed call census incomplete"
    return None


def audit_cell(args, name, driver, cell, expected, pin, control, original, output, *, historical):
    output.mkdir(mode=0o700)
    work_names = [Path(row["path"]).with_suffix(".o").name for row in control["sources"]]
    old, new, failures = {}, {}, {}
    for variant in ORIGINAL_VARIANTS:
        try:
            old[variant] = inspect_original(args, name, original[name][variant], variant,
                                            control, work_names, output)
        except ERRORS as exc:
            failures[f"original-{variant}"] = str(exc)
    for variant in VARIANTS:
        try:
            new[variant] = inspect_matrix(args, name, driver, cell, variant, expected, pin, control,
                                          work_names, output, historical=historical)
        except ERRORS as exc:
            failures[variant] = str(exc)
    coverage = {}
    for variant, obs in new.items():
        missing = sorted({"link.map", *(Path(source["path"]).with_suffix(suffix).name
                                        for source in control["sources"] for suffix in (".s", ".lst"))}
                         - obs["files"].keys())
        coverage[variant] = {"missing_artifacts": missing,
                             "same_link_replayed": bool(obs["call_evidence"])}
    report = {
        "capture_coverage": coverage,
        "original": {key: public_observation(obs) for key, obs in old.items()},
        "matrix": {key: public_observation(obs) for key, obs in new.items()},
        "failures": failures,
        "original_off": safe_compare(old.get("capture-off"), old.get("measured"), True),
        "original_repeat": safe_compare(old.get("measured"), old.get("rebuild")),
        "comparisons": {variant: safe_compare(new.get("off"), new.get(variant), "T" in features(variant))
                        for variant in VARIANTS if variant != "off"},
        "linked_diagnostics": dict(linked_edges(new)),
        "fresh_repeat": safe_compare(new.get("TLM"), new.get("TLM-repeat")),
        "original_reproduction": {
            mode: safe_compare(old.get(original_mode), new.get(mode))
            for mode, original_mode in (("off", "capture-off"), ("TLM", "measured"),
                                        ("TLM-repeat", "rebuild"))},
        "verified_negatives": [],
    }
    t = new.get("TLM")
    consistency = status_call_consistency(new, t, control)
    report["stable_call_comparisons"] = consistency
    reason = evidence_gate(cell, control, t, new.get("TLM-repeat"), report["fresh_repeat"],
                           consistency, old.get("measured"))
    full = report["comparisons"]["TLM"]
    originals_ok = all(comparison["status"] == "compared" and not comparison["workspace"]
                       for comparison in report["original_reproduction"].values())
    if not reason and (failures or not originals_ok or any(
            edge["status"] != "compared" for edge in report["linked_diagnostics"].values())):
        reason = "frozen evidence incomplete or original work inventories differ"
    if not reason and (full["status"] != "compared" or not full["execution_output_equal"]):
        reason = "capture-off comparison or execution agreement unavailable"
    literal = {key: value["literal_equal"] for key, value in full.get("images", {}).items()}
    if reason:
        decision = "unavailable"
    elif not all(literal.values()):
        decision = "strict loaded equality failed"
        reason = "literal mapped bytes, geometry or relocation effects differ"
    else:
        decision = "strict match in this setting"
    original_literal = {key: value["literal_equal"] for key, value in report["original_off"].get("images", {}).items()}
    report["outcome"] = {"state": decision, "reason": reason, "strict_equal": literal,
                         "original_strict_equal": original_literal, "attempts_inspected": len(new),
                         "local_associations": t["call_evidence"]["scope"]["local_associations"]
                         if t and t["call_evidence"] else None}
    with (output / "comparison.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")
    return report["outcome"]


def audit(args, expected, pin, control, original):
    historical_digest = args.historical_matrix_sha256
    if historical_digest is not None:
        require(re.fullmatch(r"[0-9a-f]{64}", historical_digest),
                "expected a lowercase SHA-256 for the historical matrix inventory")
    check_root(args.measured_root, args.measured_receipt, expected)
    check_root(args.repeat_root, args.repeat_receipt, expected)
    matrix_files = tree_inventory(args.matrix)
    matrix_seal = hashlib.sha256(inventory_bytes(matrix_files)).hexdigest()
    if historical_digest is not None:
        require(matrix_seal == historical_digest, "historical matrix inventory commitment differs")
    original_effective, original_summary = original
    run = read_record(args.matrix / "run.json")
    cells = [name for name, _, _ in call_cells(control)]
    inputs = [args.original, args.manifest, args.matrix, args.measured_root, args.measured_receipt,
              args.repeat_root, args.repeat_receipt]
    argv = run["argv"]
    require(valid_argv(argv) and len(argv) == 9 and Path(argv[0]).parts[-4:] ==
            ("oracle", "call_pairs", "capture_comparison", "__main__.py")
            and argv[1] == "run" and [evidence_path(path) for path in argv[2:]] == inputs,
            "retained matrix invocation differs")
    require(run["cells"] == cells and run["variants"] == list(VARIANTS)
            and run["original"] == file_identity(args.manifest), "matrix census or original binding drift")
    require({path.name for path in args.matrix.iterdir()} <= {*cells, "run.json"},
            "matrix has unexpected setting entries")
    for name in cells:
        folder = args.matrix / name
        if folder.is_dir():
            require({path.name for path in folder.iterdir()} <= set(VARIANTS),
                    f"unexpected attempt entries: {name}")
    args.inspection.mkdir(mode=0o700)
    tools = {}
    for tool in ("objdump", "readelf"):
        path = shutil.which(tool)
        require(bool(path), f"missing host inspection tool: {tool}")
        require(run_logged([path, "--version"], args.inspection, tool)["returncode"] == 0,
                f"inspection tool failed: {tool}")
        tools[tool] = {"identity": file_identity(Path(path).resolve()),
                       "version": (args.inspection / f"{tool}.stdout").read_text().splitlines()[0]}
    cells_report = {}
    for name, driver, cell in call_cells(control):
        cells_report[name] = audit_cell(args, name, driver, cell, expected, pin, control,
                                        original_effective, args.inspection / name,
                                        historical=historical_digest is not None)
        print(name, cells_report[name]["state"], flush=True)
    states = Counter(item["state"] for item in cells_report.values())
    decision = ("unavailable" if states["unavailable"] else
                "bounded stop" if states["strict loaded equality failed"] else "strict match across four settings")
    require(tree_inventory(args.matrix) == matrix_files, "matrix artifacts changed during offline audit")
    write_new(args.inspection / "matrix-inventory.json", matrix_files)
    write_new(args.inspection / "summary.json", {
        "matrix_inventory_sha256": matrix_seal, "matrix_inventory_entries": len(matrix_files),
        "outcome": decision, "cells": cells_report, "original_summary": original_summary,
        "inspection_tools": tools, "source_profile": file_identity(DATA / "control.json"),
        "original_custody": "retained inventory and recorded receipt commitments; original receipt files unavailable",
        "verified_negatives": [],
    })
    return {"strict match across four settings": 0, "bounded stop": 1, "unavailable": 2}[decision]
