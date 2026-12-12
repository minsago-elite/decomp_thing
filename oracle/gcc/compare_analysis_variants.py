"""Replay complete diagnostic analyzer censuses; never select a production profile."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from oracle.function_recovery import ScoringError, _decode_json, _read_regular_snapshot
from oracle.function_recovery_profile import (
    _artifact_metadata_from_manifest,
    _verified_artifact_manifest_snapshot,
)

DEFAULT_MANIFEST = Path(__file__).resolve().parent / "16.2.0/cc1-oracle-manifest.json"

MAX_CENSUS_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 1_000_000
MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_LOAD_RANGES = 256
VARIANTS = {
    "baseline": (),
    "no-switch": ("Decompiler Switch Analysis",),
    "no-call-convention": ("Call Convention ID",),
    "no-switch-no-call-convention": ("Call Convention ID", "Decompiler Switch Analysis"),
    "lean": ("Call Convention ID", "Decompiler Switch Analysis", "Stack", "x86 Constant Reference Analyzer"),
}
_FIELDS = {
    "schemaVersion", "kind", "authority", "inputSha256", "imageBase", "languageId",
    "compilerSpecId", "entries", "entryCount", "entriesSha256", "disabledAnalyzers",
}
_HEX = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
# Ghidra identifiers: `processor:endian:size:variant` (e.g. x86:LE:64:default; a variant may
# contain single interior spaces, as in "Real Mode") and a compiler specification id (gcc).
_TOKEN = r"[A-Za-z0-9][A-Za-z0-9_.+-]*"
_PROVENANCE = {
    "languageId": re.compile(rf"{_TOKEN}:(?:LE|BE):[1-9][0-9]{{0,2}}:{_TOKEN}(?: {_TOKEN})*\Z"),
    "compilerSpecId": re.compile(rf"{_TOKEN}\Z"),
}


def _address(value: Any) -> int:
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise ScoringError("census address is not canonical unsigned 64-bit hexadecimal")
    return int(value, 16)


def _snapshot(path: Path, label: str, limit: int) -> tuple[dict, dict]:
    payload = _read_regular_snapshot(path, label, limit)
    return _decode_json(payload, label), {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}


def _load_ranges(manifest: dict) -> tuple[tuple[int, int, bool], ...]:
    """Read bounded virtual PT_LOAD extents, without claiming file-backed bytes."""
    ranges = []
    for segment in manifest["artifacts"]["stripped"]["elf"]["programHeaders"]:
        if segment["typeName"] != "PT_LOAD":
            continue
        start, size, flags = segment["virtualAddress"], segment["memorySize"], segment["flags"]
        if (type(start) is not int or type(size) is not int or type(flags) is not int
                or not 0 <= start < 1 << 64 or not 0 <= size < 1 << 64
                or start + size > 1 << 64 or not 0 <= flags <= 7):
            raise ScoringError("invalid manifest PT_LOAD classification range")
        if size:
            if len(ranges) == MAX_LOAD_RANGES:
                raise ScoringError("manifest PT_LOAD classification ranges exceed their bound")
            ranges.append((start, start + size, bool(flags & 1)))
    return tuple(ranges)


def _entry_disposition(address: int, ranges: tuple[tuple[int, int, bool], ...]) -> str:
    matches = [executable for start, end, executable in ranges if start <= address < end]
    # Overlapping mappings and addresses outside all loads stay unresolved.
    if len(matches) != 1:
        return "unknown"
    return "executable" if matches[0] else "nonExecutable"


def _classify_entries(entries: Iterable[int], ranges: tuple[tuple[int, int, bool], ...]) -> dict:
    result = {"executableCount": 0, "nonExecutableEntries": [], "unknownEntries": []}
    for address in sorted(entries):
        disposition = _entry_disposition(address, ranges)
        if disposition == "executable":
            result["executableCount"] += 1
        else:
            result[disposition + "Entries"].append(hex(address))
    return result


def load_census(path: Path, *, variant: str, artifact: Any) -> tuple[dict, dict, tuple[int, ...]]:
    if variant not in VARIANTS:
        raise ScoringError("unknown analyzer variant")
    census, record = _snapshot(path, f"{variant} census", MAX_CENSUS_BYTES)
    if set(census) != _FIELDS or type(census.get("schemaVersion")) is not int or census["schemaVersion"] != 1:
        raise ScoringError("unsupported or non-closed census schema")
    if census["kind"] != "ghidra-function-entry-census-v1" or census["authority"] != "diagnostic-only":
        raise ScoringError("census is not diagnostic entry evidence")
    if census["inputSha256"] != artifact.input_sha256 or _address(census["imageBase"]) != artifact.elf_image_base:
        raise ScoringError("census input or image base differs from the manifest")
    for field, pattern in _PROVENANCE.items():
        value = census[field]
        if not isinstance(value, str) or not 1 <= len(value) <= 256 or not pattern.fullmatch(value):
            raise ScoringError(f"invalid census {field}")
    if census["disabledAnalyzers"] != list(VARIANTS[variant]):
        raise ScoringError("census does not prove the requested variant's exact disabled options")
    entries = census["entries"]
    count = census["entryCount"]
    if not isinstance(entries, list) or type(count) is not int or not 1 <= count <= MAX_ENTRIES or len(entries) != count:
        raise ScoringError("census entry count is invalid or incomplete")
    digest = census["entriesSha256"]
    if not isinstance(digest, str) or not _SHA.fullmatch(digest):
        raise ScoringError("invalid census entry digest")
    decoded: list[int] = []
    hasher = hashlib.sha256()
    for text in entries:
        address = _address(text)
        if decoded and address <= decoded[-1]:
            raise ScoringError("census entries must be sorted and unique")
        decoded.append(address)
        hasher.update((text + "\n").encode("ascii"))
    if hasher.hexdigest() != digest:
        raise ScoringError("census entry digest does not match the retained entries")
    return census, record, tuple(decoded)


def compare_variants(
    *, manifest_path: Path, baseline_path: Path, variant_paths: Mapping[str, Path],
    rich_artifact_path: Path | None = None, stripped_artifact_path: Path | None = None,
) -> dict:
    """Compare retained starts, optionally against complete authenticated physical facts.

    A reviewed cc1 source-function oracle is not supplied by this diagnostic path.
    Raw physical facts retain compiler-generated starts and are not source-accuracy
    or production-admission evidence.
    """
    if not variant_paths or "baseline" in variant_paths or set(variant_paths) - VARIANTS.keys():
        raise ScoringError("at least one distinct declared comparison variant is required")
    if (rich_artifact_path is None) != (stripped_artifact_path is None):
        raise ScoringError("both ELF twins are required for physical reference verification")
    manifest, manifest_record = _snapshot(manifest_path, "cc1 manifest", 16 * 1024 * 1024)
    load_ranges = _load_ranges(manifest)
    artifact = _artifact_metadata_from_manifest(manifest, "stripped")
    baseline, baseline_record, baseline_entries = load_census(baseline_path, variant="baseline", artifact=artifact)
    baseline_set = set(baseline_entries)
    variants: dict[str, dict] = {}
    for name, path in sorted(variant_paths.items()):
        census, record, entries = load_census(path, variant=name, artifact=artifact)
        if any(census[field] != baseline[field] for field in ("languageId", "compilerSpecId")):
            raise ScoringError("census language/compiler selection differs between variants")
        recovered = set(entries)
        added, removed = recovered - baseline_set, baseline_set - recovered
        variants[name] = {
            "census": record, "entryCount": len(entries), "entriesSha256": census["entriesSha256"],
            "disabledAnalyzers": census["disabledAnalyzers"],
            "addedEntries": [hex(x) for x in sorted(added)],
            "removedEntries": [hex(x) for x in sorted(removed)],
            "unchangedEntries": len(recovered & baseline_set),
            "entryClassification": _classify_entries(entries, load_ranges),
            "addedEntryClassification": _classify_entries(added, load_ranges),
            "removedEntryClassification": _classify_entries(removed, load_ranges),
        }
    report = {
        "schemaVersion": 1, "kind": "gcc-analyzer-entry-comparison-v1", "authority": "diagnostic-only",
        "productionProfileSelected": False, "releaseEligible": False,
        "reviewedAccuracy": {"status": "unavailable", "reason": "no authenticated reviewed cc1 source-function oracle"},
        "inputVerification": "manifest-metadata-only", "manifest": manifest_record,
        "inputSha256": artifact.input_sha256, "imageBase": hex(artifact.elf_image_base),
        "entryClassificationBasis": "manifest PT_LOAD virtual memory extents; overlapping or unmapped addresses are unknown; no semantic identity or accuracy authority",
        "baseline": {"census": baseline_record, "entryCount": len(baseline_entries), "entriesSha256": baseline["entriesSha256"],
                     "entryClassification": _classify_entries(baseline_entries, load_ranges)},
        "variants": variants,
    }
    if rich_artifact_path is not None:
        from oracle.physical_function_starts import collect_physical_function_starts
        with _verified_artifact_manifest_snapshot(
            manifest_path, artifact_overrides={"full": rich_artifact_path, "stripped": stripped_artifact_path},
        ) as snapshot:
            if hashlib.sha256(snapshot.manifest_payload).hexdigest() != manifest_record["sha256"]:
                raise ScoringError("manifest changed before authenticated reference capture")
            reference = collect_physical_function_starts(
                snapshot.artifact_paths["rich"], expected_sha256=snapshot.manifest["artifacts"]["full"]["sha256"],
            )
        if _address(reference["elfImageBase"]) != artifact.elf_image_base:
            raise ScoringError("physical reference image base differs from recovered census")
        physical = {_address(item["rva"]) + artifact.elf_image_base for item in reference["functions"]}
        # A raw non-executable/unknown observation cannot acquire membership authority
        # from a coinciding physical address, and remains in the complete raw deltas.
        physical = {address for address in physical if _entry_disposition(address, load_ranges) == "executable"}
        report["inputVerification"] = "manifest-and-elf-twins-verified"
        report["physicalReference"] = reference
        report["physicalReference"]["authority"] = "diagnostic-physical-starts-with-no-policy-exclusions"
        for variant in variants.values():
            for label in ("addedEntries", "removedEntries"):
                variant[label + "InPhysicalReference"] = [entry for entry in variant[label] if _address(entry) in physical]
        report["baseline"]["entriesInPhysicalReference"] = len(baseline_set & physical)
    # Bound the exact serialized report before any publication.
    if len(report_bytes(report)) > MAX_REPORT_BYTES:
        raise ScoringError("analyzer comparison exceeds its report byte bound")
    return report


def report_bytes(report: dict) -> bytes:
    return (json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
