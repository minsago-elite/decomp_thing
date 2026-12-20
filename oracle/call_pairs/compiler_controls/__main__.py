"""Run and independently inspect the registered authored development controls."""

import argparse
from pathlib import Path
import os
import platform
import sys

import elftools
from elftools.common.exceptions import ELFError

from oracle.call_pairs.toolchain.__main__ import (
    _BUILD, local_path, read_json, read_registration, receipt, separate, write_new,
)
from oracle.call_pairs.toolchain.environment import guest_path
from oracle.call_pairs.toolchain.metadata import VerificationError, encode, require
from oracle.elf_oracle import VerificationError as ElfVerificationError
from .capture import (
    DATA, VARIANTS, capture_attempt, compare_identities, file_identity, recipe, registered_control,
    selected_tools, utc_now, verify_binding,
)
from .evidence import inspect_calls, loaded_differences, loaded_image, verify_twins


def call_cells(control):
    for driver in control["drivers"]:
        for cell in control["cells"]:
            yield f"{driver}-{cell['optimization'][1:]}", driver, cell


def audit_attempt(attempt, output, root, receipt_path, control, pin, expected, driver, opt, variant):
    record = read_json(attempt / "capture.json")
    summaries = {
        "signed_release": pin["release"],
        "signed_index": pin["index"],
        "required_fingerprints": [
            {key: keypin[key] for key in ("primary", "signer")} for keypin in pin["keys"]
        ],
        "toolchain_runtime": expected["runtime"],
    }
    for field, registered in summaries.items():
        require(field in record, f"capture summary missing {field}")
        require(encode(record[field]) == encode(registered), f"capture summary differs in {field}")
    require((record["driver"], record["optimization"], record["variant"]) == (driver, opt, variant)
            and record["bindings"] == expected["bindings"]
            and record["toolchain_files"] == expected["files"]
            and record["versions"] == expected["versions"], "capture setting or installation drift")
    steps = recipe(control, pin, expected, driver, opt, variant)
    verify_binding(attempt, record, steps, root)
    registered_driver = guest_path(root, pin["drivers"][driver][0])
    require(record["root"] == str(root)
            and record["driver_identity"] == {"canonical": registered_driver,
                                               "identity": expected["files"][registered_driver]}
            and record["control_profile"] == file_identity(DATA / "control.json"),
            "source profile, driver or replay root drift")
    replay_receipt = local_path(record["receipt"])
    require(replay_receipt == receipt_path
            and file_identity(replay_receipt) == record["receipt_identity"]
            and read_json(replay_receipt) == receipt(root, expected),
            "replay receipt drift during audit")
    files = record["files"]
    require(all(files[source["path"]]["sha256"] == source["sha256"] for source in control["sources"]),
            "captured source identity differs from published inputs")
    for step, (stage, args, inputs, outputs) in zip(record["steps"], steps, strict=True):
        if stage.startswith("compile-") or stage == "link":
            log = (attempt / f"{stage}.stderr").read_text() + "\n" + (attempt / f"{stage}.stdout").read_text()
            require(step["tool"] == selected_tools(root, expected, stage, args, log, inputs, outputs),
                    f"tool trace identity drift: {stage}")
    report = {"capture": file_identity(attempt / "capture.json"),
              "rich_load": loaded_image(attempt / "work/rich"),
              "stripped_load": loaded_image(attempt / "work/stripped"),
              "pyelftools": elftools.__version__}
    verify_twins(report["rich_load"], report["stripped_load"])
    report["twins"] = "same loaded semantics"
    if variant == "measured":
        report["call_evidence"] = inspect_calls(attempt, output, control)
    return record, report


def without_capture_flags(stage, command):
    args = command[1:]
    if stage.startswith("compile-"):
        return ["<assembly>" if arg.endswith(".s") else arg
                for arg in args if not arg.startswith("-al=")]
    if "-Map" in args:
        index = args.index("-Map")
        return args[:index] + args[index + 2:]
    return args


def compare_capture(measured, comparison):
    require(measured["driver_identity"] == comparison["driver_identity"]
            and measured["bindings"] == comparison["bindings"],
            "driver or environment identity drift in comparison")
    left, right = measured["steps"], comparison["steps"]
    require([step["stage"] for step in left] == [step["stage"] for step in right],
            "comparison stage drift")
    effective = {}
    for a, b in zip(left, right, strict=True):
        if "tool" not in a and "tool" not in b:
            continue
        require("tool" in a and "tool" in b, "missing comparison tool identity")
        first, second = a["tool"], b["tool"]
        require((first["canonical"], first["identity"]) == (second["canonical"], second["identity"]),
                "assembler/linker identity drift in comparison")
        require(without_capture_flags(a["stage"], first["argv"])
                == without_capture_flags(b["stage"], second["argv"]),
                f"effective tool flags differ beyond capture: {a['stage']}")
        if first["argv"] != second["argv"]:
            effective[a["stage"]] = [first["argv"], second["argv"]]
    return effective


def audit(output, review, roots, receipts, control, pin, expected):
    review.mkdir(mode=0o700)
    all_rows = {}
    for name, driver, cell in call_cells(control):
        row_dir = review / name
        row_dir.mkdir(mode=0o700)
        reports, captures = {}, {}
        for variant in VARIANTS:
            dest = row_dir / variant
            dest.mkdir(mode=0o700)
            try:
                captures[variant], reports[variant] = audit_attempt(
                    output / name / variant, dest, roots[variant], receipts[variant], control, pin, expected,
                    driver, cell["optimization"], variant)
                report = reports[variant]
                error = report.get("call_evidence", {}).get("dwarf_error")
                if error is not None:
                    report.update(status="unavailable", reason=f"DWARF inspection unavailable: {error}")
                else:
                    report["status"] = "inspected"
            except (VerificationError, ElfVerificationError, ELFError, OSError, ValueError, KeyError,
                    IndexError) as exc:
                reports[variant] = {"status": "unavailable", "reason": str(exc)}
            write_new(dest / "inspection.json", reports[variant])
        record = {"driver": driver, **cell, "attempts": reports,
                  "fixture_conclusion": "withheld", "reference_authority": "unavailable",
                  "independent_custodian": "unavailable", "reviewed_source_contract": "unavailable",
                  "confirmatory_use": "withheld", "negative_coverage": "unavailable",
                  "verified_negatives": [], "comparisons": {}}
        if "measured" in captures:
            for variant in ("capture-off", "rebuild"):
                if variant not in captures:
                    record["comparisons"][variant] = {"status": "unavailable"}
                    continue
                measured, other = captures["measured"], captures[variant]
                try:
                    flags = compare_capture(measured, other)
                    record["comparisons"][variant] = {
                        "status": "compared",
                        "effective_tool_argv_differences": flags,
                        "file_differences": compare_identities(measured["files"], other["files"]),
                        "loaded_differences": {
                            twin: loaded_differences(reports["measured"][twin], reports[variant][twin])
                            for twin in ("rich_load", "stripped_load")
                        },
                        "loaded_differences_after_excluding_build_id_descriptor": {
                            twin: loaded_differences(reports["measured"][twin], reports[variant][twin],
                                                     ignore_build_id_descriptor=True)
                            for twin in ("rich_load", "stripped_load")
                        },
                    }
                except VerificationError as exc:
                    record["comparisons"][variant] = {"status": "unavailable", "reason": str(exc)}
        all_rows[name] = record
        evidence = reports["measured"].get("call_evidence")
        reasons = []
        for mode in ("capture-off", "rebuild"):
            comparison = record["comparisons"].get(mode, {})
            if comparison.get("status") != "compared":
                reasons.append(f"{mode}: comparison unavailable")
            elif any(comparison["loaded_differences"].values()):
                note_only = not any(
                    comparison["loaded_differences_after_excluding_build_id_descriptor"].values())
                reasons.append(f"{mode}: GNU build ID descriptor differs" if note_only
                               else f"{mode}: loaded image differs beyond GNU build ID descriptor")
            elif mode == "rebuild" and comparison["file_differences"]:
                reasons.append("rebuild: complete artifact identities differ")
        if not evidence:
            reasons.append("same-link call evidence unavailable")
        elif reports["measured"]["status"] == "unavailable":
            reasons.append(reports["measured"]["reason"])
        elif cell["requires_pairs"] and not (
                evidence["scope"]["local_associations"] == len(control["targets"]) == len(evidence["raw_sites"])):
            reasons.append("optimized typed call-site census incomplete")
        if evidence and not reasons:
            if not cell["requires_pairs"]:
                record["fixture_conclusion"] = "diagnostic"
            else:
                record["fixture_conclusion"] = "same-link associations demonstrated locally"
        record["withheld_reasons"] = reasons
        write_new(row_dir / "cell.json", record)
        print(f"{name} {record['fixture_conclusion']}; "
              f"local associations={evidence['scope']['local_associations'] if evidence else 'unavailable'}",
              flush=True)
    summary = {name: record["fixture_conclusion"] for name, record in all_rows.items()}
    write_new(review / "summary.json", summary)
    return 1 if "withheld" in summary.values() else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "audit"))
    for field in ("output", "measured_root", "measured_receipt", "rebuild_root", "rebuild_receipt"):
        parser.add_argument(field)
    parser.add_argument("--inspection",
                        help="fresh sibling report directory for a separate audit")
    args = parser.parse_args()
    try:
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "registered controls require Linux x86-64")
        os.umask(0o022)
        for field in ("output", "measured_root", "measured_receipt", "rebuild_root",
                      "rebuild_receipt", "inspection"):
            supplied = getattr(args, field)
            if supplied is not None:
                setattr(args, field, local_path(supplied))
        separate(args.output, args.measured_root, args.measured_receipt, args.rebuild_root,
                 args.rebuild_receipt, _BUILD / "call-pair-toolchain-tmp")
        if args.action == "audit":
            require(args.inspection is not None, "audit requires a fresh --inspection path")
            separate(args.inspection, args.output, args.measured_root, args.measured_receipt,
                     args.rebuild_root, args.rebuild_receipt, _BUILD / "call-pair-toolchain-tmp")
        else:
            require(args.inspection is None, "run writes its inspection under the run directory")
        expected, pin, lock = read_registration()
        control = registered_control(pin)
        roots = {"measured": args.measured_root, "capture-off": args.measured_root,
                 "rebuild": args.rebuild_root}
        receipts = {"measured": args.measured_receipt, "capture-off": args.measured_receipt,
                    "rebuild": args.rebuild_receipt}
        if args.action == "run":
            args.output.mkdir(mode=0o700)
            write_new(args.output / "run.json", {"argv": sys.argv, "start": utc_now(),
                                                 "package_count": len(lock["packages"]),
                                                 "cells": [name for name, _, _ in call_cells(control)],
                                                 "variants": VARIANTS})
            for name, driver, cell in call_cells(control):
                row_dir = args.output / name
                row_dir.mkdir(mode=0o700)
                for variant in VARIANTS:
                    print(f"{name} {variant}", flush=True)
                    capture_attempt(roots[variant], receipts[variant], expected, pin, control,
                                    driver, cell["optimization"], variant, row_dir / variant)
        return audit(args.output, args.inspection or (args.output / "inspection"), roots, receipts,
                     control, pin, expected)
    except (VerificationError, ElfVerificationError, ELFError, OSError, ValueError) as exc:
        print(f"compiler controls unavailable: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
