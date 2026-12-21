"""Validate and compare captured history without invoking historical commands."""

from pathlib import Path
import subprocess
import tarfile

from oracle.call_pairs.capture_comparison.collection import verify_steps
from oracle.call_pairs.capture_comparison.images import compare_images, image, twin_check
from oracle.call_pairs.capture_comparison.original import check_record_bindings, verify_original
from oracle.call_pairs.compiler_controls.capture import VARIANTS, recipe
from oracle.call_pairs.toolchain.__main__ import read_registration, verify_inputs
from oracle.call_pairs.toolchain.metadata import encode, VerificationError

from .canonical import digest, file_identity, load, require
from .inputs import BASE, CELLS, INTEGRATED, POLICY, PRODUCING, REGISTRATION
from .supplement import GUEST_PATH, MissingMember, package_member

CONTROL_DIR = "benchmarks/call-pairs/development/compiler-controls"
TOOL_DIR = "benchmarks/call-pairs/development/toolchain"
POLICY_PATH = "docs/decisions/call-pair-same-link-source-v1.md"
REGISTRATION_PATH = "docs/decisions/call-pair-corpus-v1.md"
PROFILE = TOOL_DIR + "/profile.json"
CONTROL = CONTROL_DIR + "/control.json"
OBSERVED = TOOL_DIR + "/observed.lock.json"
PACKAGES = TOOL_DIR + "/packages.lock.json"
PROCEDURE = (
    CONTROL_DIR + "/README.md",
    "oracle/call_pairs/compiler_controls/__main__.py",
    "oracle/call_pairs/compiler_controls/capture.py",
    "oracle/call_pairs/compiler_controls/evidence.py",
    "oracle/call_pairs/toolchain/__main__.py",
    "oracle/call_pairs/toolchain/environment.py",
    "oracle/call_pairs/toolchain/metadata.py",
)
BASE_PATHS = (REGISTRATION_PATH, POLICY_PATH, PROFILE, CONTROL, OBSERVED, PACKAGES,
              "docs/decisions/call-pair-evaluation-v1.md", *PROCEDURE)


def git_blob(revision, path):
    return subprocess.run(["git", "show", f"{revision}:{path}"], check=True,
                          capture_output=True, timeout=15).stdout


def policies():
    files = {path: git_blob(BASE, path) for path in BASE_PATHS
             if path not in (REGISTRATION_PATH, POLICY_PATH)}
    files[REGISTRATION_PATH] = git_blob(REGISTRATION, REGISTRATION_PATH)
    files[POLICY_PATH] = git_blob("be9b148b7fbbdeb2815ba4c89840f44a9deb47d9", POLICY_PATH)
    require(digest(files[POLICY_PATH]) == POLICY and
            Path(POLICY_PATH).read_bytes() == files[POLICY_PATH], "policy commitment differs")
    for path in [*PROCEDURE, PROFILE, CONTROL, OBSERVED, PACKAGES]:
        require(files[path] == git_blob(PRODUCING, path) == git_blob(INTEGRATED, path),
                f"historical producing file differs: {path}")
    return files


def _receipt(raw, lock):
    receipt = load(raw)
    require(isinstance(receipt, dict) and set(receipt) == {"schema", "device", "inode", "observation_sha256"}
            and receipt["schema"] == 1 and type(receipt["device"]) is int and receipt["device"] > 0
            and type(receipt["inode"]) is int and receipt["inode"] > 0
            and receipt["observation_sha256"] == digest(encode(lock).encode())
            and encode(receipt).encode() == raw, "receipt/observation commitment differs")
    return receipt


def verify_history(inputs, base, scratch):
    lock, profile, packages = read_registration()
    require(lock == load(base[OBSERVED]) and profile == load(base[PROFILE])
            and packages == load(base[PACKAGES]), "runtime registration differs from measured base")
    require(lock["bindings"]["root_sha256"] ==
            "a50ca77d4c04292f09aee0c90a12baa65e25c0101e293ea7045ea68af27489c3",
            "root manifest commitment differs")
    control = load(base[CONTROL])
    verified = verify_inputs(inputs.root / "input/signed", profile, packages, scratch)
    require(len(verified["packages"]) == 60, "signed package count differs")
    observed = {"/" + key.removeprefix("installed/"): [key, data]
                for key, data in inputs.files.items() if key.startswith("installed/")}
    require(len(observed) == 49, "installed file count differs")
    for guest, (key, data) in observed.items():
        expected = lock["files"].get(guest)
        require(expected is not None and {"size": len(data), "sha256": digest(data)} ==
                {name: expected[name] for name in ("size", "sha256")}
                and not (inputs.root / "input" / key).stat().st_mode & 0o111,
                f"locked file differs: {key}")
    link_faults = {}
    try:
        supplemental = package_member(inputs.root / "input" / "signed", verified)
    except (FileNotFoundError, MissingMember):
        link_faults[GUEST_PATH] = "missing-input"
    except (ValueError, tarfile.TarError):
        link_faults[GUEST_PATH] = "artifact-mismatch"
    except (OSError, subprocess.SubprocessError):
        link_faults[GUEST_PATH] = "dependency-unavailable"
    else:
        observed[GUEST_PATH] = supplemental

    effective, receipt_ids = {}, set()
    for tree in ("integrated", "original"):
        private = inputs.root / "input" / tree
        _integrated_graph, _summary = verify_original(
            private / "acceptance", private / "inventory.json", lock, profile, control
        ) if tree == "integrated" else ({}, None)
        receipts = {variant: inputs.tree(tree, f"receipt-{variant}.json")
                    for variant in ("measured", "rebuild")}
        for raw in receipts.values():
            current = _receipt(raw, lock)
            receipt_ids.add((current["device"], current["inode"]))
        for cell in CELLS:
            driver, opt = cell.rsplit("-", 1)
            for variant in VARIANTS:
                attempt = private / f"acceptance/{cell}/{variant}"
                capture = load(inputs.tree(tree, f"acceptance/{cell}/{variant}/capture.json"))
                root, receipt, work = inputs.recorded_path(tree, cell, variant, capture)
                reference = receipts["rebuild" if variant == "rebuild" else "measured"]
                b, sha = file_identity(reference)
                require(receipt.name.endswith(".json") and capture["receipt_identity"] ==
                        {"size": b, "sha256": sha}, "attempt receipt differs")
                require(capture["bindings"] == lock["bindings"], "retained root manifest differs")
                if tree == "original":
                    check_record_bindings(capture, lock, profile, control, driver, "-" + opt, variant, original=True)
                    effective[cell, variant] = verify_steps(
                        attempt, capture, recipe(control, profile, lock, driver, "-" + opt, variant),
                        lock, root, work, original=True)
    require(len(receipt_ids) == 4, "historical root identities were reused")
    return lock, profile, control, effective, observed, link_faults


def _check_twin(rich, stripped):
    try:
        return "pass", twin_check(rich, stripped)
    except VerificationError:
        return "fail", compare_images(rich, stripped)


def comparisons(inputs, cell):
    """Compute all comparisons from their bound bytes. Never expose these images to a reader."""
    result = {}
    for tree in ("original", "integrated"):
        images, work, twins = {}, {}, {}
        for variant in VARIANTS:
            folder = inputs.root / "input" / tree / f"acceptance/{cell}/{variant}/work"
            rich, stripped = (image(folder / name) for name in ("rich", "stripped"))
            images[variant] = (rich, stripped)
            twins[variant] = _check_twin(rich, stripped)
            work[variant] = {path.name: file_identity(path.read_bytes()) for path in folder.iterdir()}
        delta = [compare_images(before, after) for before, after in
                 zip(images["measured"], images["capture-off"], strict=True)]
        rebuilt = [compare_images(before, after) for before, after in
                   zip(images["measured"], images["rebuild"], strict=True)]
        require(all(row["literal_equal"] and not row["file_ranges"] for row in rebuilt)
                == (work["measured"] == work["rebuild"]), "rebuild comparison inconsistency")
        result[tree] = {"twins": {variant: state for variant, (state, _) in twins.items()}, "capture": delta,
                        "rebuild": rebuilt, "rebuildWorkEqual": work["measured"] == work["rebuild"]}
    require(result["original"] == result["integrated"], "historical comparison differs across trees")
    rows = result["original"]
    statuses = {
        "twin": "pass" if set(rows["twins"].values()) == {"pass"} else "fail",
        "rebuild": "pass" if rows["rebuildWorkEqual"] else "fail",
        "capture-raw": "pass" if all(r["literal_equal"] for r in rows["capture"]) else "fail",
        "capture-header-normalized": "pass" if all(not r["header_normalized"] for r in rows["capture"]) else "fail",
        "capture-descriptor-masked": "pass" if all(not r["header_and_descriptor_normalized"]
                                                for r in rows["capture"]) else "fail",
    }
    return statuses, result
