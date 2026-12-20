#!/usr/bin/env python3
"""Offline consistency check of the retained GCC driver call-pair measurements.

This re-reads the evidence retained for the development case and checks that the
historical v2 call-pair partitions, the machine-call component and the pinned
inputs agree. It captures nothing, decodes nothing, runs no target analysis and
reads no held-out data. The historical scorer, its model and the component
verifier are used unchanged. Results carry no evidence authority: the original
qualification stays incomplete and non-release, and the two Ghidra-based
captures share a decoder. The v2 semantics are kept apart from the ``cpe-v1``
research protocol, and nothing here maps one onto the other.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
from types import ModuleType
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from oracle.gcc.bound_recovered_model import load_bound_stripped_model  # noqa: E402
from oracle.gcc.report_accuracy_coverage import CoverageError, _ratio  # noqa: E402
from oracle.gcc.report_call_edges import score_report  # noqa: E402

REPORT_ID = "gcc-driver-call-pair-development-measurement-v1"
HISTORICAL_SEMANTICS = "gcc-driver-call-edge-score-v2"
PROFILE_DIRECTORY = "oracle/gcc/16.2.0"
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_INPUT_BYTES = 64 * 1024 * 1024
OUTPUT_DIRECTORY = "build"

# The bound model of the stored historical scores, and the distinct production
# replay model that must never stand in for it (decoded model of the selected
# function replay).
HISTORICAL_MODEL_SHA256 = "0c6814473ef9e05d5b9f77c3fea837bc16e0812c4bb0c2e273bd5d695736f379"
REPLAY_MODEL_SHA256 = "0c8f89f9346782f4bcc9ee4d421200aa7ba29122ce762eb4b267b64b0496d1c1"

NEEDED_ROLES = (
    "stripped-twin", "rich-twin", "artifact-manifest", "function-oracle", "source-lock", "build-record",
    "historical-score-model", "historical-score-binding", "historical-score-qualification",
    "historical-call-score", "machine-call-evidence", "machine-call-request", "machine-call-report",
)
PRIVATE_RUNTIME_KEYS = ("bundleRoot", "ghidraArchivePath")

# Totals recorded in the issue and the retained reports.
HISTORICAL = {
    "rawRecoveredPairs": 8905, "excluded": 2011, "eligible": 6894, "matched": 5536, "unknown": 1358,
    "fabricated": 0, "missingKnownPositives": 0, "referencePairs": 5536, "tailMarkedReferencePairs": 10,
}
HISTORICAL_SET_SHA256 = {
    "recovered": "7884246b24615c837ceac1cbec92f1593962a9d36a38cf584b25f3233a0535fd",
    "matched": "857643a0201e0a9a7a84bc550fb0c9ef72b660a6ea7d53cf6176d22244ac594d",
    "unknown": "bf2bc94ae58cc488a247c08f28c60b24f667e47082f2eae1aeca79f9db08be0c",
    "excluded": "1349631d9b41e80d25dae3e6cc5dabfe9905f6bd036209864ac0e7b59ea84532",
    "tailMarkedReference": "918717d3444e3490d1ea9423ac5676fae0972c39f2faa75db8da398279b32b72",
}
MACHINE = {
    "roots": 3430, "rawFunctionSymbols": 4069, "canonicalFunctions": 12844, "instructionAttempts": 223963,
    "physicalCallSites": 15376, "positiveInternalCallSites": 11174, "directedPairs": 6417,
    "unresolvedCallSites": 4202, "rootsWithUnresolvedOwnership": 12, "rootsWithTraversalStops": 695,
    "zeroCallRoots": 891,
}
MACHINE_PAIR_SET_SHA256 = "d269118a74eb3c4fa6c7594ec7387be89d59dffd94f65a067334a855aa902a9e"


class MeasurementError(ValueError):
    pass


class Ledger:
    """Accumulates the passed checks; the first failed check stops the run."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.items: Counter[str] = Counter()

    def item(self, identifier: str, condition: bool, message: str) -> None:
        """Per-record check; one summary row is retained for all records."""
        if not condition:
            raise MeasurementError(f"{identifier}: {message}")
        self.items[identifier] += 1

    def finish(self) -> list[dict[str, Any]]:
        return self.rows + [{"id": name, "records": count} for name, count in sorted(self.items.items())]

    def expect(self, identifier: str, observed: Any, expected: Any) -> None:
        if observed != expected:
            shown = repr(observed) if len(repr(observed)) <= 200 else f"a {type(observed).__name__} of {len(observed)} entries"
            raise MeasurementError(f"{identifier}: observed {shown}, expected {expected!r}"[:600])
        row: dict[str, Any] = {"id": identifier}
        if isinstance(expected, (int, str, bool)) and len(str(expected)) <= 80:
            row["value"] = expected
        self.rows.append(row)

    def require(self, identifier: str, condition: bool, message: str) -> None:
        if not condition:
            raise MeasurementError(f"{identifier}: {message}")
        self.rows.append({"id": identifier})


# --- retained helpers -------------------------------------------------------

_MODULES: dict[str, ModuleType] = {}


def _script(name: str, relative: str) -> ModuleType:
    if name not in _MODULES:
        spec = importlib.util.spec_from_file_location(name, REPOSITORY_ROOT / relative)
        if spec is None or spec.loader is None:
            raise MeasurementError(f"cannot load retained reader: {relative}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _MODULES[name] = module
    return _MODULES[name]


def inventory_module() -> ModuleType:
    return _script("call_pair_replay_inventory_reader", "benchmarks/call-pairs/replay/verify_inventory.py")


def machine_verifier() -> ModuleType:
    return _script("machine_call_component_verifier", "scripts/verify-machine-call-component-evidence.py")


def digest_of_pairs(pairs: Any) -> str:
    digest = hashlib.sha256()
    for caller, callee in sorted(pairs):
        digest.update(f"{caller:#x} {callee:#x}\n".encode("ascii"))
    return digest.hexdigest()


def canonical_text(value: Any) -> bytes:
    """Output bytes: sorted keys, compact separators and one final newline."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def historical_bytes(report: dict[str, Any]) -> bytes:
    """Serialization used by the historical scorer when it writes its report."""
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")


def reference_digest(value: Any) -> str:
    """Digest form of the binding's target descriptor and range commitments."""
    return hashlib.sha256((json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")).hexdigest()


# --- pinned inputs ----------------------------------------------------------


def input_paths(root: Path = REPOSITORY_ROOT, overrides: dict[str, Path] | None = None) -> dict[str, Path]:
    inventory = inventory_module().load_inventory()
    rows = {row["role"]: row for row in inventory["files"]}
    paths = {role: root / rows[role]["path"] for role in NEEDED_ROLES}
    for role, path in (overrides or {}).items():
        if role not in paths:
            raise MeasurementError(f"unknown input role: {role}")
        paths[role] = Path(path)
    return paths


def read_pinned(path: Path, row: dict[str, Any], role: str) -> bytes:
    replay = inventory_module()
    try:
        if path.resolve(strict=True) != path or not path.is_file():
            raise MeasurementError(f"input {role} must be a regular file without symlinks")
        with path.open("rb") as source:
            # Read past the pinned length so that an oversized substitute is seen whole.
            data = source.read(MAX_INPUT_BYTES + 1)
    except (OSError, RuntimeError):
        raise MeasurementError(f"cannot read input {role}") from None
    if role == "historical-score-model" and hashlib.sha256(data).hexdigest() == REPLAY_MODEL_SHA256:
        raise MeasurementError("program model is the production replay model, not the bound historical model")
    try:
        replay.check_bytes(data, row, role)
    except replay.InventoryError as error:
        raise MeasurementError(f"input {role} differs from its pinned identity: {error}") from None
    return data


def verify_inputs(paths: dict[str, Path], ledger: Ledger, root: Path = REPOSITORY_ROOT) -> tuple[dict[str, bytes], dict[str, dict[str, Any]], dict[str, Any]]:
    """Check the pinned inventory, then the byte identity of each input used."""
    replay = inventory_module()
    inventory = replay.load_inventory()
    try:
        documents, snapshot_blobs, missing_optional = replay.verify_files(root, inventory)
    except replay.InventoryError as error:
        raise MeasurementError(f"pinned inventory rejected: {error}") from None
    ledger.expect("inventory-paths", len(snapshot_blobs) + len(missing_optional), len(inventory["files"]))
    rows = {row["role"]: row for row in inventory["files"]}
    data: dict[str, bytes] = {}
    for role in NEEDED_ROLES:
        data[role] = read_pinned(paths[role], rows[role], role)
    ledger.expect("inputs-pinned", sorted(data), sorted(NEEDED_ROLES))
    history = {"documents": documents, "snapshotBlobs": snapshot_blobs, "missingOptional": missing_optional}
    return data, rows, history


def verify_model_substitution(model_sha256: str, binding: dict[str, Any], qualification: dict[str, Any], ledger: Ledger) -> None:
    ledger.expect("model-is-historical", model_sha256, HISTORICAL_MODEL_SHA256)
    ledger.expect("binding-names-historical-model", binding["programModel"]["sha256"], HISTORICAL_MODEL_SHA256)
    ledger.expect("qualification-names-historical-model", qualification["programModelSha256"], HISTORICAL_MODEL_SHA256)
    ledger.expect("binding-model-bytes", qualification["programModelBytes"], binding["programModel"]["bytes"])


def load_ranges(elf: bytes) -> tuple[int, list[tuple[int, int]], list[int]]:
    """Image base, executable RVA ranges and their segment indexes from ELF64 program headers."""
    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        raise MeasurementError("input is not a little-endian ELF64 image")
    file_type, machine = struct.unpack_from("<HH", elf, 16)
    if file_type != 2 or machine != 62:
        raise MeasurementError("input is not an x86-64 ET_EXEC image")
    offset, = struct.unpack_from("<Q", elf, 32)
    size, count = struct.unpack_from("<HH", elf, 54)
    if size != 56 or offset + size * count > len(elf):
        raise MeasurementError("unsupported program header table")
    loads = []
    for index in range(count):
        kind, flags, _, vaddr, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", elf, offset + size * index)
        if kind == 1 and memsz > 0:
            loads.append((index, flags, vaddr, filesz, memsz))
    base = min(vaddr for _, _, vaddr, _, _ in loads)
    executable = [(vaddr - base, vaddr + memsz - base, index) for index, flags, vaddr, filesz, memsz in loads if flags & 1]
    return base, [(start, end) for start, end, _ in executable], [index for *_, index in executable]


def verify_target(data: dict[str, bytes], oracle_raw: dict[str, Any], binding: dict[str, Any],
                  manifest: dict[str, Any], ledger: Ledger) -> dict[str, Any]:
    target = binding["targetDescriptor"]
    ledger.expect("target-descriptor-digest", reference_digest(target), binding["targetDescriptorSha256"])
    twins = {}
    for role, name in (("stripped-twin", "stripped"), ("rich-twin", "full")):
        base, ranges, indexes = load_ranges(data[role])
        twins[name] = (base, ranges)
        segments = indexes
        ledger.expect(f"{name}-twin-sha256", hashlib.sha256(data[role]).hexdigest(), manifest["artifacts"][name]["sha256"])
        ledger.expect(f"{name}-twin-bytes", len(data[role]), manifest["artifacts"][name]["bytes"])
        ledger.expect(f"{name}-twin-loaded-segments", indexes, manifest["artifacts"][name]["elf"]["executableLoad"]["segmentIndexes"])
    base, ranges = twins["stripped"]
    ledger.expect("twins-share-loaded-ranges", twins["full"], twins["stripped"])
    ledger.expect("image-base-elf-vs-binding", hex(base), target["imageBase"])
    for twin in ("stripped", "rich"):
        artifact = oracle_raw["artifacts"][twin]
        ledger.expect(f"oracle-{twin}-image-base", artifact["elfImageBase"], target["imageBase"])
        ledger.expect(f"oracle-{twin}-loaded-ranges",
                      [(int(item["start"], 16), int(item["endExclusive"], 16)) for item in artifact["executableRvaRanges"]], ranges)
    ledger.expect("oracle-stripped-input", oracle_raw["artifacts"]["stripped"]["inputSha256"], hashlib.sha256(data["stripped-twin"]).hexdigest())
    ledger.expect("oracle-rich-input", oracle_raw["artifacts"]["rich"]["inputSha256"], hashlib.sha256(data["rich-twin"]).hexdigest())
    document = {"schemaVersion": 1, "imageBase": hex(base),
                "ranges": [{"startRva": hex(start), "endExclusiveRva": hex(end)} for start, end in ranges]}
    ledger.expect("executable-ranges-digest", reference_digest(document), target["executableRangesSha256"])
    ledger.expect("binding-input-is-stripped-twin", binding["inputBinary"]["sha256"], hashlib.sha256(data["stripped-twin"]).hexdigest())
    ledger.expect("binding-manifest", binding["artifactManifestSha256"], hashlib.sha256(data["artifact-manifest"]).hexdigest())
    return {"imageBase": hex(base), "executableRvaRanges": [[hex(start), hex(end)] for start, end in ranges],
            "executableSegmentIndexes": segments}


# --- historical v2 partitions ------------------------------------------------


def _pairs(report: dict[str, Any], key: str) -> list[tuple[int, int]]:
    return [(int(item["callerRva"], 16), int(item["calleeRva"], 16)) for item in report[key]]


def _reason_sets(rows: list[dict[str, Any]]) -> dict[tuple[str, ...], list[tuple[int, int]]]:
    groups: dict[tuple[str, ...], list[tuple[int, int]]] = defaultdict(list)
    for item in rows:
        groups[tuple(item["reasonCodes"])].append((int(item["callerRva"], 16), int(item["calleeRva"], 16)))
    return groups


def model_pairs(model_bytes: bytes, rvas: dict[str, int], image_base: int) -> tuple[list[tuple[int, int]], int]:
    """Raw call entries of the bound model, resolved to start coordinates."""
    entries = []
    for function in json.loads(model_bytes)["functions"]:
        caller = rvas[function["id"]]
        for callee in function.get("calls", []):
            target = rvas.get(callee)
            if target is None:
                if len(callee) > 19 or not callee.startswith("fn_") or any(ch not in "0123456789abcdef" for ch in callee[3:]) or len(callee) == 3:
                    raise MeasurementError("model call target has no address identifier")
                target = int(callee[3:], 16) - image_base
            entries.append((caller, target))
    return entries, len(set(entries))


def reconcile_historical(stored: dict[str, Any], rescored: dict[str, Any], entries: list[tuple[int, int]], ledger: Ledger,
                         stored_sha256: str) -> dict[str, Any]:
    """Reconcile the stored v2 report with the independently rebuilt model pairs and the scorer's rerun."""
    sets = {name: _pairs(stored, key) for name, key in (
        ("matched", "matchedEdges"), ("unknown", "unknownRecoveredEdges"), ("fabricated", "fabricatedEdges"),
        ("excluded", "excludedRecoveredEdges"), ("missing", "missingEdges"), ("reference", "oracleEdges"))}
    for name, pairs in sets.items():
        ledger.expect(f"stored-{name}-has-no-repeats", len(pairs), len(set(pairs)))
    part = {name: set(pairs) for name, pairs in sets.items()}
    recovered = set(entries)
    scored = part["matched"] | part["unknown"] | part["fabricated"]
    ledger.require("recovered-partition-disjoint", len(recovered) == sum(
        len(part[name]) for name in ("matched", "unknown", "fabricated", "excluded")), "partition members overlap or leave recovered pairs out")
    ledger.expect("recovered-membership", part["matched"] | part["unknown"] | part["fabricated"] | part["excluded"], recovered)
    ledger.expect("reference-membership", part["reference"], part["matched"] | part["missing"])
    ledger.require("reference-and-missing-disjoint", not part["matched"] & part["missing"], "known positive both matched and missing")
    repeated = sum(count > 1 for count in Counter(entries).values())
    ledger.expect("raw-recovered-entries", len(entries), HISTORICAL["rawRecoveredPairs"])
    ledger.expect("recovered-distinct", len(recovered), HISTORICAL["rawRecoveredPairs"])
    for name, key in (("excluded", "excluded"), ("eligible", None), ("matched", "matched"), ("unknown", "unknown"),
                      ("fabricated", "fabricated"), ("missingKnownPositives", "missing"), ("referencePairs", "reference")):
        observed = len(scored) if key is None else len(part[key])
        ledger.expect(f"count-{name}", observed, HISTORICAL[name])
    tails = {(int(item["callerRva"], 16), int(item["calleeRva"], 16)) for item in stored["oracleEdges"] if item["tailCall"]}
    ledger.expect("tail-marked-reference-pairs", len(tails), HISTORICAL["tailMarkedReferencePairs"])
    ledger.require("tail-pairs-are-reference-pairs", tails <= part["reference"], "tail marks outside the reference pairs")
    ledger.expect("stored-tail-count", stored["oracle"]["tailCallEdgeCount"], len(tails))

    summary = stored["summary"]
    matched, unknown, fabricated = len(part["matched"]), len(part["unknown"]), len(part["fabricated"])
    expected = {
        "referenceCount": len(part["reference"]), "rawRecoveredCount": len(recovered), "scoredRecoveredCount": len(scored),
        "excludedRecoveredCount": len(part["excluded"]), "truePositives": matched, "falsePositives": fabricated,
        "unknownRecoveredCount": unknown, "falseNegatives": len(part["missing"]),
        "precisionBounds": {"lower": _ratio(matched, len(scored)), "upper": _ratio(matched + unknown, len(scored))},
        "recall": _ratio(matched, len(part["reference"])),
        "precision": None, "precisionStatus": "bounded-with-unknowns",
    }
    for key, value in expected.items():
        ledger.expect(f"summary-{key}", summary[key], value)
    ledger.expect("summary-threshold", {key: summary["thresholdAssessment"][key] for key in ("precision", "recall", "releaseEligible")},
                  {"precision": "unproven", "recall": "pass", "releaseEligible": False})
    ledger.expect("stored-scorer-flags", (stored["reportId"], stored["productionVerified"]), (HISTORICAL_SEMANTICS, False))

    digests = {"recovered": digest_of_pairs(recovered), "matched": digest_of_pairs(part["matched"]),
               "unknown": digest_of_pairs(part["unknown"]), "excluded": digest_of_pairs(part["excluded"]),
               "tailMarkedReference": digest_of_pairs(tails)}
    for name, value in digests.items():
        ledger.expect(f"membership-digest-{name}", value, HISTORICAL_SET_SHA256[name])
    ledger.require("rescored-equals-stored", rescored == stored, "the historical scorer's rerun differs from the retained report")
    ledger.expect("rescored-bytes-equal-stored-file", hashlib.sha256(historical_bytes(rescored)).hexdigest(), stored_sha256)

    unknown_groups = _reason_sets(stored["unknownRecoveredEdges"])
    excluded_groups = _reason_sets(stored["excludedRecoveredEdges"])
    reason_tables: list[list[str]] = []
    reason_index: dict[tuple[str, ...], int] = {}

    def reasons(group: tuple[str, ...]) -> int:
        if group not in reason_index:
            reason_index[group] = len(reason_tables)
            reason_tables.append(list(group))
        return reason_index[group]

    def rows(groups: dict[tuple[str, ...], list[tuple[int, int]]]) -> list[list[Any]]:
        return [[hex(caller), hex(callee), reasons(group)] for group in sorted(groups) for caller, callee in sorted(groups[group])]

    unknown_rows, excluded_rows = rows(unknown_groups), rows(excluded_groups)
    coverage = stored["callerCoverage"]
    unresolved_sites: Counter[str] = Counter()
    for caller in coverage:
        unresolved_sites.update(caller["unresolvedSiteKinds"])
    limitation_groups = Counter(tuple(caller["limitationReasons"]) for caller in coverage)
    return {
        "semantics": {"id": HISTORICAL_SEMANTICS, "keepsTailCalls": True,
                      "notCpeV1": "different populations and denominators from the cpe-v1 research protocol; no mapping or promotion"},
        "counts": {"rawModelEntries": len(entries), "distinctRecoveredPairs": len(recovered), "duplicateRecoveredGroups": len(entries) - len(recovered),
                   "excluded": len(part["excluded"]), "eligible": len(scored), "matched": matched, "unknown": unknown,
                   "fabricated": fabricated, "missingKnownPositives": len(part["missing"]),
                   "referencePairs": len(part["reference"]), "tailMarkedReferencePairs": len(tails)},
        "precisionBounds": summary["precisionBounds"], "knownPositiveRecall": summary["recall"],
        "membershipSha256": digests,
        "reasonSets": reason_tables,
        "excludedReasonSetCounts": {str(reasons(group)): len(pairs) for group, pairs in sorted(excluded_groups.items())},
        "unknownReasonSetCounts": {str(reasons(group)): len(pairs) for group, pairs in sorted(unknown_groups.items())},
        "pairColumns": ["callerRva", "calleeRva", "reasonSet"],
        "excludedPairs": excluded_rows, "unknownPairs": unknown_rows,
        "matchedPairs": [[hex(c), hex(d)] for c, d in sorted(part["matched"])],
        "tailMarkedReferencePairs": [[hex(c), hex(d)] for c, d in sorted(tails)],
        "duplicates": {"recoveredSide": {"groups": repeated, "surplusEntries": len(entries) - len(recovered)},
                       "referenceSide": "unavailable: only distinct pair lists survive, so DWARF sites per reference pair are not retained"},
        "siteInformation": "unavailable for every historical pair list; no per-site records were retained",
        "callSiteKindCounters": {
            "values": stored["oracle"]["callSiteKinds"],
            "additive": False,
            "note": "counters overlap (an endpoint-exclusion counter repeats a site already counted under its target kind); they do not partition sites and have no total",
        },
        "scoreableCallerCoverage": {
            "callers": len(coverage), "withCompleteEmittedCallCoverage": sum(c["completeEmittedCallCoverage"] for c in coverage),
            "withCompleteNegativeEvidence": stored["oracle"]["callersWithCompleteNegativeEvidence"],
            "withLocatedCallSites": sum(c["hasLocatedCallSites"] for c in coverage),
            "limitationReasonGroups": [{"reasons": list(reasons_), "callers": count} for reasons_, count in sorted(limitation_groups.items())],
            "unresolvedSiteTotalsByKind": dict(sorted(unresolved_sites.items())),
            "unresolvedSiteTotalsNote": "sites of scoreable callers only; each site has one kind",
        },
    }


# --- machine component --------------------------------------------------------


def hexint(value: str) -> int:
    return int(value, 16)


def reconcile_machine(report: dict[str, Any], evidence: dict[str, Any], oracle_rows: dict[str, tuple[int, Any]], image_base: int,
                      ledger: Ledger) -> dict[str, Any]:
    """Independently recount the machine report from its retained records."""
    ledger.expect("machine-image-base", report["imageBase"], hex(image_base))
    roots = {}
    locators = set()
    for root in report["roots"]:
        ledger.item("root-identity-unique", root["id"] not in roots, "duplicate root identity")
        roots[root["id"]] = root
        locators.update(origin["locator"] for origin in root["origins"])
        ledger.item("root-negative-completeness-false", root["negativeCompleteness"] is False, "root claims negative completeness")
    canonical = {}
    for row in report["canonicalPopulation"]:
        ledger.item("canonical-identity-unique", row["id"] not in canonical, "duplicate canonical function")
        canonical[row["id"]] = row
    expected_rows = {identifier: (rva, None if row is None else (row["kind"], row["reason"])) for identifier, (rva, row) in oracle_rows.items()}
    observed_rows = {row["id"]: (None if row["rva"] is None else hexint(row["rva"]), None if row["exclusion"] is None else (row["exclusion"]["kind"], row["exclusion"]["reason"]))
                     for row in report["canonicalPopulation"]}
    ledger.expect("canonical-identity-matches-oracle", observed_rows, expected_rows)
    for row in report["canonicalPopulation"]:
        ledger.item("canonical-root-links", all(identifier in roots for identifier in row["rootIds"]), "canonical row names an unknown root")
    without_canonical = []
    for root in roots.values():
        row = None if root["rva"] is None else canonical.get(f"function-rva-{root['rva']}")
        if row is None:
            # Only a root with a recorded ownership problem may lack a canonical function.
            ledger.item("root-without-canonical-has-ownership-problem", bool(root["ownershipProblems"]),
                           "root without a canonical function records no ownership problem")
            without_canonical.append(root["id"])
        else:
            ledger.item("root-canonical-link", root["id"] in row["rootIds"], "canonical row does not name the root at its start")

    sites_by_root: Counter[str] = Counter()
    instruction_rvas: set[int] = set()
    pair_sites: dict[tuple[int, int], list[int]] = defaultdict(list)
    unresolved = []
    dispositions: Counter[str] = Counter()
    for call in report["calls"]:
        root = roots.get(call["callerRoot"])
        ledger.item("site-root-known", root is not None, "call site names an unknown root")
        caller, site = hexint(call["callerRva"]), hexint(call["instructionRva"])
        ledger.item("site-caller-identity", call["callerCanonicalId"] == f"function-rva-{call['callerRva']}" and call["callerCanonicalId"] in canonical,
                       "caller identity disagrees with its start coordinate")
        ledger.item("site-root-start", root["rva"] is None or hexint(root["rva"]) == caller, "call root start disagrees with the caller coordinate")
        ledger.item("site-in-root-extent", root["endExclusiveRva"] is None or caller <= site < hexint(root["endExclusiveRva"]),
                       "call instruction lies outside its owning root extent")
        ledger.item("site-instruction-length", len(bytes.fromhex(call["instructionBytes"])) == call["instructionLength"], "instruction length disagrees with its bytes")
        ledger.item("site-fallthrough", hexint(call["fallthroughAddress"]) == image_base + site + call["instructionLength"], "fallthrough disagrees with the site coordinate")
        ledger.item("site-unique", site not in instruction_rvas, "two call sites share one instruction coordinate")
        instruction_rvas.add(site)
        sites_by_root[call["callerRoot"]] += 1
        dispositions[call["disposition"]] += 1
        target = call["directTargetRva"]
        if target is not None:
            ledger.item("site-target-coordinate", hexint(call["directTargetAddress"]) - image_base == hexint(target), "target address disagrees with its start coordinate")
        identity = call["targetCanonicalId"]
        if identity is not None:
            ledger.item("site-target-identity", target is not None and identity == f"function-rva-{target}" and identity in canonical,
                           "target identity disagrees with its start coordinate")
        if call["disposition"] == "positive-internal-exact-start":
            ledger.item("positive-site-endpoints", identity is not None and call["classification"] == "direct-call", "positive site lacks a canonical direct target")
            pair_sites[(caller, hexint(target))].append(site)
        else:
            unresolved.append([hex(caller), hex(site), call["disposition"], None if target is None else hex(hexint(target))])

    ledger.expect("roots", len(roots), MACHINE["roots"])
    ledger.expect("raw-function-symbols", len(locators), MACHINE["rawFunctionSymbols"])
    ledger.expect("canonical-functions", len(canonical), MACHINE["canonicalFunctions"])
    ledger.expect("instruction-attempts", sum(root["instructionAttempts"] for root in roots.values()), MACHINE["instructionAttempts"])
    ledger.expect("physical-sites", len(report["calls"]), MACHINE["physicalCallSites"])
    positives = sum(len(sites) for sites in pair_sites.values())
    ledger.expect("positive-internal-sites", positives, MACHINE["positiveInternalCallSites"])
    ledger.expect("directed-pairs", len(pair_sites), MACHINE["directedPairs"])
    ledger.expect("unresolved-sites", len(unresolved), MACHINE["unresolvedCallSites"])
    ledger.expect("sites-partition", positives + len(unresolved), len(report["calls"]))
    ownership = [root for root in roots.values() if root["ownershipProblems"]]
    stops = [root for root in roots.values() if root["traversalStops"]]
    both = [root for root in ownership if root["traversalStops"]]
    ledger.expect("roots-with-ownership-problems", len(ownership), MACHINE["rootsWithUnresolvedOwnership"])
    ledger.expect("roots-with-traversal-stops", len(stops), MACHINE["rootsWithTraversalStops"])
    zero = [root for root in roots.values() if sites_by_root[root["id"]] == 0]
    ledger.expect("zero-call-roots", len(zero), MACHINE["zeroCallRoots"])
    counts = {name: evidence["counts"][name] for name in evidence["counts"]}
    ledger.expect("evidence-counts", counts, {
        "rawFunctionSymbols": len(locators), "roots": len(roots), "canonicalFunctions": len(canonical), "instructionAttempts": MACHINE["instructionAttempts"],
        "physicalCallSites": len(report["calls"]), "positiveInternalCallSites": positives, "unresolvedCallSites": len(unresolved),
        "rootsWithUnresolvedOwnership": len(ownership), "rootsWithTraversalStops": len(stops)})
    ledger.expect("pair-membership-digest", digest_of_pairs(pair_sites), MACHINE_PAIR_SET_SHA256)

    order = sorted(roots)
    zero_groups = Counter((bool(root["ownershipProblems"]), bool(root["traversalStops"])) for root in zero)
    return {
        "counts": {"roots": len(roots), "rawFunctionSymbols": len(locators), "canonicalFunctions": len(canonical),
                   "instructionAttempts": MACHINE["instructionAttempts"], "physicalCallSites": len(report["calls"]),
                   "positiveInternalSites": positives, "directedPairs": len(pair_sites), "unresolvedSites": len(unresolved)},
        "rootsWithoutCanonicalFunction": len(without_canonical),
        "dispositions": dict(sorted(dispositions.items())),
        "pairsBySiteCount": {str(size): count for size, count in sorted(Counter(len(sites) for sites in pair_sites.values()).items())},
        "duplicatePairGroups": sum(len(sites) > 1 for sites in pair_sites.values()),
        "pairMembershipSha256": digest_of_pairs(pair_sites),
        "pairColumns": ["callerRva", "calleeRva", "siteInstructionRvas"],
        "pairs": [[hex(caller), hex(callee), [hex(site) for site in sorted(sites)]] for (caller, callee), sites in sorted(pair_sites.items())],
        "unresolvedColumns": ["callerRva", "instructionRva", "disposition", "targetRva"],
        "unresolvedSites": sorted(unresolved, key=lambda row: (hexint(row[1]), row[2])),
        "rootGroups": {
            "withOwnershipProblems": len(ownership), "withTraversalStops": len(stops), "inBothGroups": len(both),
            "inEitherGroup": len(ownership) + len(stops) - len(both),
            "note": "the two groups are counted separately; they are not summed unless the overlap is shown",
        },
        "zeroCallRoots": {"count": len(zero), "byOwnershipAndStops": [
            {"ownershipProblems": key[0], "traversalStops": key[1], "roots": count} for key, count in sorted(zero_groups.items())]},
        "rootColumns": ["id", "rva", "sites", "ownershipProblems", "traversalStops"],
        "roots": [[identifier, roots[identifier]["rva"], sites_by_root[identifier], sorted(roots[identifier]["ownershipProblems"]),
                   sorted(roots[identifier]["traversalStops"])] for identifier in order],
        "negativeCompleteness": False,
    }


# --- provenance and limits ----------------------------------------------------


def verify_component(evidence_path: Path, ledger: Ledger) -> tuple[bytes, dict[str, Any]]:
    verifier = machine_verifier()
    try:
        report_bytes, counts = verifier.verify_evidence(evidence_path)
    except (verifier.VerificationError, OSError, KeyError, TypeError) as error:
        raise MeasurementError(f"machine component verification failed: {error}") from None
    ledger.expect("machine-component-verifier", counts["physicalCallSites"], MACHINE["physicalCallSites"])
    return report_bytes, counts


def history_status(documents: dict[str, Any], snapshot_blobs: dict[str, str], missing_optional: list[str]) -> dict[str, Any]:
    replay = inventory_module()
    try:
        gaps = replay.verify_history(REPOSITORY_ROOT, documents, snapshot_blobs)
    except replay.InventoryError as error:
        raise MeasurementError(f"producer history rejected: {error}") from None
    if gaps["machine"]:
        raise MeasurementError("machine producer history is unavailable: " + "; ".join(gaps["machine"]))
    return {name: {"status": "unavailable" if gaps[name] else "available", "gaps": gaps[name]} for name in ("machine", "study", "external")} | {
        "externalRetainedFiles": "absent" if missing_optional else "present"}


def provenance(binding: dict[str, Any], qualification: dict[str, Any], evidence: dict[str, Any], request: dict[str, Any],
               report: dict[str, Any], source_lock: dict[str, Any], build_record: dict[str, Any], data: dict[str, bytes],
               documents: dict[str, Any], ledger: Ledger) -> dict[str, Any]:
    runtime = evidence["runtime"]
    ledger.expect("upstream-revision-binding-vs-lock", binding["sourceRevision"], source_lock["revision"]["commit"])
    ledger.expect("upstream-revision-build-record", build_record["oracle"]["sourceRevision"], source_lock["revision"]["commit"])
    ledger.expect("build-record-lock-digest", build_record["oracle"]["sourceLockSha256"], hashlib.sha256(data["source-lock"]).hexdigest())
    ledger.expect("machine-runtime-vs-report", {key: report["runtime"][key] for key in runtime}, runtime)
    ledger.expect("machine-language-vs-binding", (runtime["languageId"], binding["targetDescriptor"]["ghidraLanguage"]),
                  ("x86:LE:64:default", "x86:LE:64:default"))
    ledger.expect("machine-input-is-full-twin", evidence["inputs"]["rich"]["sha256"], hashlib.sha256(data["rich-twin"]).hexdigest())
    ledger.expect("machine-report-input", report["inputSha256"], evidence["inputs"]["rich"]["sha256"])
    ledger.expect("machine-canonical-oracle", evidence["inputs"]["canonicalOracle"]["sha256"], hashlib.sha256(data["function-oracle"]).hexdigest())
    ledger.expect("machine-manifest", evidence["inputs"]["artifactManifest"]["sha256"], hashlib.sha256(data["artifact-manifest"]).hexdigest())
    ledger.expect("machine-request-digest", report["requestSha256"], hashlib.sha256(data["machine-call-request"]).hexdigest())
    ledger.expect("machine-request-binds-inputs", (request["richFile"]["sha256"], request["canonicalOracle"]["sha256"], request["manifestSha256"]),
                  (evidence["inputs"]["rich"]["sha256"], evidence["inputs"]["canonicalOracle"]["sha256"], evidence["inputs"]["artifactManifest"]["sha256"]))
    ledger.expect("machine-limits-bound-request", report["limits"], request["limits"])
    limits = request["limits"]
    observed = {"roots": len(report["roots"]), "calls": len(report["calls"]),
                "instructionAttempts": sum(r["instructionAttempts"] for r in report["roots"])}
    ledger.require("machine-within-limits", observed["roots"] <= limits["maximumRoots"] and observed["calls"] <= limits["maximumCalls"] and
                   observed["instructionAttempts"] <= limits["maximumInstructions"] and
                   evidence["payloads"]["report"]["bytes"] <= limits["maximumOutputBytes"], "retained population exceeds the committed limits")
    shared = binding["ghidraArchive"]["sha256"] == runtime["archiveSha256"]
    ledger.expect("shared-ghidra-archive", shared, True)
    producer = evidence["source"]
    return {
        "upstreamRevision": {"gcc": source_lock["oracle"]["version"], "commit": source_lock["revision"]["commit"],
                             "tagObject": source_lock["revision"]["tagObject"], "checkedAgainst": ["historical binding", "build record", "source lock"]},
        "producerHistory": {
            "machineComponent": {"commit": producer["commit"], "tree": producer["tree"], "sourceFiles": len(producer["files"]),
                                 "verifiedBy": "scripts/verify-machine-call-component-evidence.py", "objects": "required and present"},
            "historicalModelExporter": {"sourceCommit": "unavailable", "sourceTree": "unavailable",
                                        "reason": "the binding records an exporter byte commitment but no source commit or tree"},
            "externalComponent": ({"commit": documents["external-call-evidence"]["source"]["commit"],
                                   "tree": documents["external-call-evidence"]["source"]["tree"],
                                   "verifiedBy": "not run by this command (optional capture)"}
                                  if "external-call-evidence" in documents else {"status": "retained files absent"}),
        },
        "buildObservations": {
            "driverBuildImage": build_record["environment"]["container"]["digest"],
            "historicalExporterSha256": binding["exporter"]["sha256"],
            "ghidraArchiveSha256": runtime["archiveSha256"],
            "machineBridgeSha256": runtime["bridgeSha256"], "machineBundleManifestSha256": runtime["bundleManifestSha256"],
            "machineProducerJar": {"bytes": evidence["producerJar"]["bytes"], "sha256": evidence["producerJar"]["sha256"],
                                   "status": "build observation; bytes not verified or attested"},
            "historicalReceiptLineageSha256": binding["receiptLineageSha256"],
        },
        "unavailableAttestations": [
            "source-to-binary attestation for the machine producer JAR",
            "exporter source commit and tree for the historical model",
            "producer JVM version and peak memory for the machine capture",
            "host resource envelope for the historical model export",
            "an independent same-build listing or linker map that resolves disputed sites",
            "per-site records for the historical pair lists",
        ],
        "machineCapture": {
            "limits": limits, "observed": {key: observed[key] for key in ("roots", "calls", "instructionAttempts")},
            "reportBytes": evidence["payloads"]["report"]["bytes"], "languageId": runtime["languageId"], "languageVersion": runtime["languageVersion"],
            "imageBase": report["imageBase"], "selectedArtifact": "full twin", "canonicalOracleRecords": len(report["canonicalPopulation"]),
            "decoderAuthentication": report["decoderAuthentication"], "containmentStatus": report["containmentStatus"],
        },
        "sharedDecoder": {
            "sameGhidraArchive": shared, "ghidraArchiveSha256": runtime["archiveSha256"],
            "limitation": "the historical recovery and the machine component use the same bundled Ghidra decoder, so agreement between "
                          "them is not independent evidence about disputed pairs",
        },
    }


def authority(qualification: dict[str, Any], binding: dict[str, Any]) -> dict[str, Any]:
    return {
        "scope": "development-observation-only", "offline": True, "newCapture": False, "heldOutAccess": False, "newLabels": False,
        "historicalScorerChanged": False, "releaseEligible": False, "productionAccepted": False, "redistribution": "unresolved",
        "originalQualification": {key: qualification[key] for key in (
            "provider", "complete", "scored", "benchmarkAccepted", "releaseEligible", "limitation")},
        "originalCompleteness": {"modelComplete": qualification["complete"], "machineComponentComplete": False,
                                 "negativeCompleteness": False, "precision": "bounded-with-unknowns, exact value unavailable"},
        "sourceRevision": binding["sourceRevision"],
    }


# --- driver ---------------------------------------------------------------------


def measure(paths: dict[str, Path] | None = None, root: Path = REPOSITORY_ROOT) -> dict[str, Any]:
    """Run every check and return the measurement; any failed check raises."""
    ledger = Ledger()
    paths = paths or input_paths(root)
    data, rows, history = verify_inputs(paths, ledger, root)
    documents = history["documents"]
    binding, qualification = json.loads(data["historical-score-binding"]), json.loads(data["historical-score-qualification"])
    verify_model_substitution(hashlib.sha256(data["historical-score-model"]).hexdigest(), binding, qualification, ledger)
    manifest, oracle_raw = json.loads(data["artifact-manifest"]), json.loads(data["function-oracle"])
    target = verify_target(data, oracle_raw, binding, manifest, ledger)
    ledger.expect("profile-directory", paths["artifact-manifest"].parent, paths["function-oracle"].parent)

    report_bytes, _ = verify_component(paths["machine-call-evidence"], ledger)
    ledger.expect("machine-report-decoded-sha256", hashlib.sha256(report_bytes).hexdigest(), rows["machine-call-report"]["decoded"]["sha256"])
    machine_report = json.loads(report_bytes)
    evidence, request = json.loads(data["machine-call-evidence"]), json.loads(data["machine-call-request"])

    try:
        bound = load_bound_stripped_model(paths["artifact-manifest"].parent, paths["historical-score-model"],
                                          paths["historical-score-binding"], paths["historical-score-qualification"])
        scored = score_report(paths["artifact-manifest"].parent, paths["historical-score-model"],
                              paths["historical-score-binding"], paths["historical-score-qualification"])
    except CoverageError as error:
        raise MeasurementError(f"historical reader rejected the inputs: {error}") from None
    ledger.expect("bound-model-function-count", len(bound.model.functions), binding["programModel"]["functionCount"])
    image_base = bound.model.image_base
    rvas = {function.identifier: function.rva for function in bound.model.functions}
    entries, _ = model_pairs(data["historical-score-model"], rvas, image_base)
    stored = json.loads(data["historical-call-score"])
    historical = reconcile_historical(stored, scored.report, entries, ledger, rows["historical-call-score"]["sha256"])

    oracle_rows = {function.identifier: (function.rva, function.exclusion and {"kind": function.exclusion.kind, "reason": function.exclusion.reason})
                   for function in bound.oracle.functions}
    machine = reconcile_machine(machine_report, evidence, oracle_rows, image_base, ledger)
    provenance_section = provenance(binding, qualification, evidence, request, machine_report, json.loads(data["source-lock"]),
                                    json.loads(data["build-record"]), data, documents, ledger)
    availability = history_status(documents, history["snapshotBlobs"], history["missingOptional"])
    ledger.require("stored-report-v2-is-original", stored["reportId"] == HISTORICAL_SEMANTICS and stored["schemaVersion"] == 2,
                   "the retained report is not the original v2 report")
    inputs = [{"role": role, "bytes": rows[role]["bytes"], "sha256": rows[role]["sha256"], **({"decoded": rows[role]["decoded"]} if "decoded" in rows[role] else {})}
              for role in NEEDED_ROLES]
    measurement = {
        "schemaVersion": 1, "reportId": REPORT_ID,
        "requirements": {"pyelftools": "0.33", "python": "3.12 or later"},
        "authority": authority(qualification, binding),
        "inventory": {"sha256": inventory_module().INVENTORY_SHA256, "studySnapshot": inventory_module().STUDY},
        "inputs": {"files": inputs, "historicalModelSha256": HISTORICAL_MODEL_SHA256, "rejectedReplayModelSha256": REPLAY_MODEL_SHA256,
                   "binding": {"programModelBytes": binding["programModel"]["bytes"], "functionCount": binding["programModel"]["functionCount"],
                               "outputTreeSha256": binding["outputTreeSha256"], "receiptLineageSha256": binding["receiptLineageSha256"]},
                   "target": target},
        "provenance": provenance_section,
        "historical": historical,
        "machine": machine,
        "checks": ledger.finish(),
        "objectAvailability": {"note": "depends on the local Git object database; excluded from measurementSha256", **availability},
    }
    return measurement


def write_output(path: Path, payload: bytes) -> None:
    root = (REPOSITORY_ROOT / OUTPUT_DIRECTORY).resolve()
    destination = path if path.is_absolute() else Path.cwd() / path
    destination = Path(os.path.normpath(destination))
    if root not in destination.parents:
        raise MeasurementError(f"output must be a new file under {OUTPUT_DIRECTORY}/ of the repository")
    if len(payload) > MAX_OUTPUT_BYTES:
        raise MeasurementError("measurement exceeds its output byte limit")
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    except FileExistsError:
        raise MeasurementError("output already exists; choose a new path") from None
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new JSON file under build/")
    arguments = parser.parse_args(argv)
    try:
        measurement = measure()
        payload = canonical_text(measurement)
        core = canonical_text({key: value for key, value in measurement.items() if key != "objectAvailability"})
        write_output(arguments.output, payload)
    except MeasurementError as error:
        print(f"measurement rejected: {error}", file=sys.stderr)
        return 1
    historical, machine = measurement["historical"]["counts"], measurement["machine"]["counts"]
    print(f"historical v2: {historical['distinctRecoveredPairs']} recovered = {historical['matched']} matched + "
          f"{historical['unknown']} unknown + {historical['fabricated']} fabricated + {historical['excluded']} excluded; "
          f"{historical['eligible']} eligible, {historical['missingKnownPositives']} missing known positives, "
          f"{historical['tailMarkedReferencePairs']} tail-marked reference pairs")
    print(f"machine component: {machine['roots']} roots, {machine['physicalCallSites']} sites = "
          f"{machine['positiveInternalSites']} positive internal ({machine['directedPairs']} directed pairs) + "
          f"{machine['unresolvedSites']} unresolved")
    availability = measurement["objectAvailability"]
    print(f"producer history: machine {availability['machine']['status']}, study snapshot {availability['study']['status']}, "
          f"external {availability['external']['status']}")
    print("Development observation only; no release, production or redistribution authority.")
    print(f"output sha256 {hashlib.sha256(payload).hexdigest()} ({len(payload)} bytes) -> {arguments.output}")
    print(f"measurementSha256 {hashlib.sha256(core).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
