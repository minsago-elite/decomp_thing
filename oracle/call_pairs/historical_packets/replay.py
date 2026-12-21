"""Audit authored forms from original bytes and an independent GNU decoder."""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import (FORMAT, QUESTIONS, REVIEWERS, EvidenceError, check, file_sha256,
                     form_id, identity, scope_identity, source_identities)


INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )*[0-9a-f]{2})\s+(\S.*)$")
TRANSFER = re.compile(r"^(callq?|jmpq?)\s+(?:0x)?([0-9a-f]+)$")
PREFIXES = frozenset(bytes.fromhex("26 2e 36 3e 64 65 66 67 f0 f2 f3")) | frozenset(range(0x40, 0x50))


class Decoder:
    def __init__(self) -> None:
        executable = shutil.which("objdump")
        if executable is None:
            raise EvidenceError("GNU objdump is required")
        self.path = Path(executable)
        version = self._run("--version").splitlines()[0]
        if not version.startswith("GNU objdump "):
            raise EvidenceError("GNU objdump is required")
        self.identity = {"version": version, "sha256": file_sha256(self.path)}

    def _run(self, *args: str) -> str:
        return subprocess.run(
            [str(self.path), *args], env={"LC_ALL": "C"}, capture_output=True,
            check=True, text=True, timeout=10,
        ).stdout

    def decode(self, scratch: Path, start: int, code: bytes) -> list[tuple[int, bytes, str]]:
        image = scratch / "fragment"
        image.write_bytes(code)
        output = self._run("-D", "-z", "-b", "binary", "-m", "i386:x86-64",
                           "--insn-width=15", f"--adjust-vma={start}", "--", str(image))
        instructions = []
        next_address = start
        for line in output.splitlines():
            row = INSTRUCTION.fullmatch(line)
            if row is None:
                continue
            at, raw, asm = row.groups()
            address = int(at, 16)
            data = bytes.fromhex(raw)
            if address != next_address or code[address - start:address - start + len(data)] != data:
                raise EvidenceError("decoder coverage or byte mismatch")
            instructions.append((address, data, asm.strip()))
            next_address += len(data)
        if next_address != start + len(code):
            raise EvidenceError("decoder omitted fragment bytes")
        return instructions


def _destination(at: int, instruction: bytes) -> int:
    # Reconstruct little-endian displacement without using the decoder's operand.
    unsigned = sum(byte << (8 * i) for i, byte in enumerate(instruction[1:]))
    bits = 8 * (len(instruction) - 1)
    displacement = unsigned - (1 << bits) if unsigned >> (bits - 1) else unsigned
    return (at + len(instruction) + displacement) % (1 << 64)


def _derive_scope(source: dict, case: dict, image_bytes: dict[int, int]) -> tuple[list, list, list]:
    caller = case["caller"]
    key = str(caller)
    layout = source["ownership"]["layout"]["ranges"]
    notes = source["ownership"]["notes"]["ranges"]
    ranges = layout.get(key, [])
    gaps = set()
    if case["state"] not in ("available", "withheld"):
        gaps.add(case["state"])
    if not ranges:
        gaps.add("missing-scope")
    if key not in notes or notes[key] != ranges:
        gaps.add("unconfirmed-ownership")

    relocations = source["relocations"]
    if not relocations["complete"]:
        gaps.add("unknown-relocations")
    fragments = []
    for start, end in ranges:
        contested = False
        for claims in (layout, notes):
            for owner, extents in claims.items():
                if owner != key and any(max(start, lo) < min(end, hi) for lo, hi in extents):
                    contested = True
        if contested:
            gaps.add("competing-owner")
        data = bytes(image_bytes[at] for at in range(start, end))
        boundaries = []
        for address, size in source["boundaries"]["rows"]:
            if start <= address and address + size <= end:
                boundaries.append([address - caller, size])
        unstable = []
        for lo, hi in relocations["unstable"]:
            overlap = range(max(start, lo), min(end, hi))
            if overlap:
                unstable.append([overlap.start - caller, overlap.stop - caller])
        fragments.append({
            "start": start - caller, "end": end - caller, "bytes": data.hex(),
            "boundaries": boundaries, "unstable": unstable,
            "ownershipConfirmed": not contested and [start, end] in notes.get(key, []),
        })
    return ranges, sorted(gaps), fragments


def _inspect(case: dict, fragments: list, gaps: list, decoder: Decoder, scratch: Path) -> dict:
    caller, target = case["caller"], case["target"]
    calls, transfers, windows, searched = [], [], [], []
    blocks = set(gaps)
    for fragment in fragments:
        start = fragment["start"] + caller
        code = bytes.fromhex(fragment["bytes"])
        searched.append([fragment["start"], fragment["end"]])
        decoded = decoder.decode(scratch, start, code)
        boundary_match = ([[at - caller, len(data)] for at, data, _ in decoded]
                          == fragment["boundaries"] and all(
                              not asm.startswith(("(bad)", ".")) for _, _, asm in decoded))
        if not boundary_match:
            blocks.add("boundary-evidence-conflict")
        unstable = {at for lo, hi in fragment["unstable"] for at in range(lo + caller, hi + caller)}
        if unstable:
            blocks.add("unstable-bytes")

        by_start = {at: (data, asm) for at, data, asm in decoded}
        for index, opcode in enumerate(code):
            if opcode != 0xe8:
                continue
            at = start + index
            window = code[index:index + 5]
            destination = None
            if index and code[index - 1] in PREFIXES:
                status = "unsupported-prefix"
                blocks.add(status)
            elif len(window) < 5:
                status = "incomplete-window"
                blocks.add(status)
            else:
                destination = _destination(at, window)
                status = "instruction-start" if by_start.get(at, (None,))[0] == window else "embedded"
                if destination == target:
                    blocks.add("possible-call-window")
            windows.append([at - caller, window.hex(), destination - caller if destination is not None else None,
                            status])

        for at, data, asm in decoded:
            if (not boundary_match or not fragment["ownershipConfirmed"]
                    or "unknown-relocations" in gaps or not unstable.isdisjoint(range(at, at + len(data)))):
                continue
            opcode = data[0]
            if (opcode, len(data)) not in {(0xe8, 5), (0xe9, 5), (0xeb, 2)}:
                continue
            destination = _destination(at, data)
            operand = TRANSFER.fullmatch(asm)
            if (operand is None or int(operand[2], 16) != destination
                    or operand[1].startswith("call") != (opcode == 0xe8)):
                blocks.add("destination-evidence-conflict")
                continue
            if destination == target:
                witnesses = calls if opcode == 0xe8 else transfers
                witnesses.append([at - caller, data.hex(), destination - caller])

    return {
        "observations": {"call": calls, "otherTransfer": transfers, "noCandidate": not blocks},
        "search": {"ranges": searched, "examinedStarts": sum(hi - lo for lo, hi in searched),
                   "windows": windows, "blockingReasons": sorted(blocks)},
    }


def replay(source: dict, source_sha: str, public: dict, restricted: dict, scratch_root: Path) -> dict:
    """Verify packet membership and content before deriving scoped observations."""
    identities = source_identities(source, source_sha)
    check(sorted(public), ["format", "reviewers"], "unexpected public fields")
    check(sorted(restricted), ["crosswalk", "format", "identities"], "unexpected restricted fields")
    check(public["format"], FORMAT, "unexpected public format")
    check(restricted["format"], FORMAT, "unexpected restricted format")
    check(restricted["identities"], identities, "stale source or builder identity")
    check(sorted(public["reviewers"]), list(REVIEWERS), "unexpected reviewer membership")
    check(sorted(restricted["crosswalk"]), list(REVIEWERS), "unexpected crosswalk membership")

    image_bytes = {
        section["start"] + offset: byte
        for section in source["image"]["sections"]
        for offset, byte in enumerate(bytes.fromhex(section["hex"]))
    }
    expected_public = {reviewer: set() for reviewer in REVIEWERS}
    expected_crosswalk = {reviewer: set() for reviewer in REVIEWERS}
    audit_cases = {}
    decoder = Decoder()
    with TemporaryDirectory(prefix="packet-replay-", dir=scratch_root) as directory:
        for case in source["cases"]:
            ranges, gaps, fragments = _derive_scope(source, case, image_bytes)
            domain = scope_identity(identities["link"]["imageSha256"], ranges)
            state = "withheld" if case["state"] == "withheld" else "available"
            audit = {"scopeSha256": domain, "state": state, "gaps": gaps, "forms": {}}
            for reviewer in REVIEWERS:
                key = form_id(source, reviewer, case["id"])
                expected_crosswalk[reviewer].add(key)
                audit["forms"][reviewer] = key
                check(restricted["crosswalk"][reviewer].get(key),
                      {"case": case["id"], "scopeSha256": domain, "state": state},
                      "crosswalk source or availability mismatch")
                if state == "withheld":
                    continue
                expected_public[reviewer].add(key)
                submitted = public["reviewers"][reviewer].get(key)
                check(submitted, {
                    "formId": key, "scopeSha256": domain, "target": case["target"] - case["caller"],
                    "fragments": fragments, "gaps": gaps, "questions": list(QUESTIONS),
                }, "packet differs from independent source projection")

            if state == "available":
                audit.update(_inspect(case, fragments, gaps, decoder, Path(directory)))
            else:
                audit["unavailableReason"] = "authored-custody-withheld"
            audit_cases[case["id"]] = audit

    for reviewer in REVIEWERS:
        check(sorted(public["reviewers"][reviewer]), sorted(expected_public[reviewer]),
              "public membership mismatch")
        check(sorted(restricted["crosswalk"][reviewer]), sorted(expected_crosswalk[reviewer]),
              "crosswalk membership mismatch")
    return {
        "format": FORMAT, "identities": {
            **identities,
            "decoder": decoder.identity,
            "auditorSha256": file_sha256(Path(__file__)),
            "interpreter": {
                "implementation": platform.python_implementation(),
                "version": platform.python_version(),
                "sha256": file_sha256(Path(sys.executable)),
            },
        },
        "packetsSha256": identity(public),
        "crosswalkSha256": identity(restricted["crosswalk"]),
        "cases": audit_cases,
    }
