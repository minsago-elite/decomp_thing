"""Verify the immutable retained #2136 inputs without using its original roots."""

from collections import defaultdict
import hashlib
import json
from pathlib import Path
import stat

from oracle.call_pairs.compiler_controls.__main__ import call_cells
from oracle.call_pairs.compiler_controls.capture import (
    VARIANTS, file_identity, recipe,
)
from oracle.call_pairs.toolchain.__main__ import _BUILD, read_json
from oracle.call_pairs.toolchain.metadata import require
from .collection import tool_bindings, verify_result, verify_steps

PINS = _BUILD.parent / "benchmarks/call-pairs/development/capture-comparison/original.json"


def tree_inventory(base):
    require(stat.S_ISDIR(base.lstat().st_mode), "expected a regular evidence directory")
    entries = {}
    for path in sorted(base.iterdir()):
        if stat.S_ISDIR(path.lstat().st_mode):
            children = tree_inventory(path)
            require(children, "unexpected empty evidence directory")
            entries.update({f"{path.name}/{name}": value for name, value in children.items()})
        else:
            identity = file_identity(path)
            entries[path.name] = [identity["size"], identity["sha256"]]
    return entries


def inventory_bytes(entries):
    return (json.dumps(entries, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def verify_inventory(base, manifest, *, commitment, count, total):
    require(file_identity(manifest) == commitment, "original inventory commitment differs")
    expected = read_json(manifest)
    actual = tree_inventory(base)
    require(len(actual) == count and sum(item[0] for item in actual.values()) == total
            and actual == expected and inventory_bytes(actual) == manifest.read_bytes(),
            "missing, changed or unexpected original artifacts")
    return actual


def original_paths(run, name, variant):
    argv = run["argv"]
    require(len(argv) == 7 and argv[1] == "run", "unexpected original invocation")
    module = Path(argv[0])
    require(module.is_absolute() and module.parts[-4:] ==
            ("oracle", "call_pairs", "compiler_controls", "__main__.py"),
            "unexpected original entry point")
    checkout = module.parents[3]
    output, root, receipt, repeat_root, repeat_receipt = (checkout / arg for arg in argv[2:])
    require(all(path.is_relative_to(checkout / "build") and ".." not in path.parts
                for path in (output, root, receipt, repeat_root, repeat_receipt)),
            "original command paths were outside its checkout")
    require(len({output, root, receipt, repeat_root, repeat_receipt}) == 5,
            "original root or receipt was reused")
    if variant == "rebuild":
        root, receipt = repeat_root, repeat_receipt
    return output / name / variant / "work", root, receipt


def check_record_bindings(record, expected, pin, control, driver, opt, mode, *, original):
    require(record["status"] == "captured",
            record.get("reason", record.get("error", "capture unavailable")))
    require((record["driver"], record["optimization"], record["variant"]) == (driver, opt, mode),
            "different retained compiler setting or capture mode")
    bindings = tool_bindings(expected, pin, control, expected["lookup"][driver]["driver"])
    sources = bindings.pop("sources") if original else bindings["sources"]
    require(all(record[key] == value for key, value in bindings.items()), "toolchain or profile drift")
    require(all(record["files"].get(name) == value for name, value in sources.items()),
            "source differs from the published control")


def verify_original(base, manifest, expected, pin, control):
    pins = read_json(PINS)
    entries = verify_inventory(base, manifest, commitment=pins["inventory"],
                               count=pins["inventory_records"], total=pins["inventory_total_bytes"])
    work = {key: value for key, value in entries.items() if "/work/" in key}
    require(len(work) == pins["work_records"]
            and hashlib.sha256(inventory_bytes(work)).hexdigest() == pins["work_inventory_sha256"],
            "original work inventory differs")
    summary_path = base / "inspection/summary.json"
    require(file_identity(summary_path) == pins["inspection_summary"], "original summary drift")
    summary = read_json(summary_path)
    run = read_json(base / "run.json")
    cell_names = [name for name, _, _ in call_cells(control)]
    require(run["cells"] == cell_names and run["variants"] == list(VARIANTS)
            and set(summary) == set(cell_names), "original matrix census differs")
    effective = {}
    receipts = defaultdict(set)
    for name, driver, cell in call_cells(control):
        reviewed = read_json(base / "inspection" / name / "cell.json")
        require(reviewed["fixture_conclusion"] == summary[name], "original inspection summary drift")
        opt = cell["optimization"]
        effective[name] = {}
        for variant in VARIANTS:
            attempt = base / name / variant
            record = read_json(attempt / "capture.json")
            check_record_bindings(record, expected, pin, control, driver, opt, variant, original=True)
            work, root, receipt = original_paths(run, name, variant)
            require(record["root"] == str(root) and record["receipt"] == str(receipt),
                    "original root or receipt path drift")
            receipts[variant == "rebuild"].add(tuple(sorted(record["receipt_identity"].items())))
            effective[name][variant] = verify_steps(
                attempt, record, recipe(control, pin, expected, driver, opt, variant),
                expected, root, work, original=True)
            inspection = base / "inspection" / name / variant
            observed = read_json(inspection / "inspection.json")
            require(observed["status"] == "inspected" and observed["capture"] ==
                    file_identity(attempt / "capture.json"), "original inspection binding drift")
            require(reviewed["attempts"][variant] == observed, "original per-attempt inspection drift")
            for path in sorted(inspection.glob("*.invocation.json")):
                label = path.name.removesuffix(".invocation.json")
                verify_result(inspection, label, read_json(path)["argv"])
    require(all(len(values) == 1 for values in receipts.values()) and receipts[True] != receipts[False],
            "original recorded receipts are inconsistent")
    return effective, summary
