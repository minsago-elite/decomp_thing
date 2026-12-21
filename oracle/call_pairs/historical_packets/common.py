"""Shared serialization and source records for the authored packet controls."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path


class EvidenceError(ValueError):
    """A source or replay record failed verification."""


FORMAT = "authored-call-packet-controls-v1"
REVIEWERS = ("a", "b")
ANSWER_KEYS = ("call", "noCandidate", "otherTransfer")
QUESTIONS = (
    "Cite any whole ordinary direct call to the exact target in this scope.",
    "Can all supported ordinary direct call windows to that target be ruled out in this scope?",
    "Cite any other whole direct transfer to the exact target in this scope.",
)


def encode(document: object) -> bytes:
    return (json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(document: object) -> str:
    return sha256(encode(document))


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate JSON field")
        result[key] = value
    return result


def read_json(path: Path) -> dict:
    return json.loads(path.read_bytes(), object_pairs_hook=_unique)


def load_source(path: Path, expected: str) -> dict:
    raw = path.read_bytes()
    if sha256(raw) != expected:
        raise EvidenceError("authored source digest mismatch")
    source = json.loads(raw, object_pairs_hook=_unique)
    if source.get("format") != FORMAT:
        raise EvidenceError("invalid authored source format")
    return source


def image_identity(source: dict) -> str:
    return identity(source["image"])


def scope_identity(image: str, ranges: list[list[int]]) -> str:
    return identity({"imageSha256": image, "ranges": ranges})


def form_id(source: dict, reviewer: str, pair: str) -> str:
    key = bytes.fromhex(source["routingKeys"][reviewer])
    return hmac.new(key, encode([FORMAT, reviewer, pair]), "sha256").hexdigest()


def check(actual: object, expected: object, message: str) -> None:
    if encode(actual) != encode(expected):
        raise EvidenceError(message)


def source_identities(source: dict, source_sha: str) -> dict:
    return {
        "sourceSha256": source_sha,
        "link": {
            "producer": source["image"]["producer"],
            "sourceRevision": source["image"]["revision"],
            "imageSha256": image_identity(source),
        },
        "rangeLedgers": {
            name: {"producer": row["producer"], "sha256": identity(row)}
            for name, row in source["ownership"].items()
        },
        "boundaryLedger": {"producer": source["boundaries"]["producer"],
                           "sha256": identity(source["boundaries"])},
        "relocationLedger": {"producer": source["relocations"]["producer"],
                             "sha256": identity(source["relocations"])},
        "packetBuilderSha256": file_sha256(Path(__file__).with_name("build_packets.py")),
        "packetSchemaSha256": file_sha256(Path(__file__)),
    }


def validate_source(source: dict) -> None:
    """Verify the small, explicit range and byte model before either projection."""
    sections = source["image"]["sections"]
    keys = source["routingKeys"]
    if (sorted(keys) != list(REVIEWERS) or len(set(keys.values())) != len(REVIEWERS)
            or any(not re.fullmatch(r"[0-9a-f]{64}", key) for key in keys.values())):
        raise EvidenceError("invalid reviewer routes")
    previous_end = -1
    for section in sections:
        start, hex_bytes = section["start"], section["hex"]
        if (type(start) is not int or not 0 <= start < 2**32
                or not re.fullmatch(r"(?:[0-9a-f]{2}){1,256}", hex_bytes)
                or start < previous_end):
            raise EvidenceError("invalid authored image section")
        previous_end = start + len(hex_bytes) // 2
        if previous_end > 2**32:
            raise EvidenceError("authored section address overflow")

    def check_ranges(ranges: list[list[int]]) -> None:
        end = -1
        for lo, hi in ranges:
            if (type(lo) is not int or type(hi) is not int or not end <= lo < hi <= 2**32
                    or not any(s["start"] <= lo and hi <= s["start"] + len(s["hex"]) // 2
                               for s in sections)):
                raise EvidenceError("invalid authored range")
            end = hi

    ownership = source["ownership"]
    if ownership["layout"]["producer"] == ownership["notes"]["producer"]:
        raise EvidenceError("range source producers coincide")
    for ledger in ownership.values():
        for ranges in ledger["ranges"].values():
            check_ranges(ranges)
    check_ranges(source["relocations"]["unstable"])
    if type(source["relocations"]["complete"]) is not bool:
        raise EvidenceError("invalid relocation-ledger state")
    last_end = -1
    for start, length in source["boundaries"]["rows"]:
        if (type(start) is not int or type(length) is not int
                or not last_end <= start or not 1 <= length <= 15):
            raise EvidenceError("invalid authored instruction listing")
        check_ranges([[start, start + length]])
        last_end = start + length
    seen = set()
    for case in source["cases"]:
        if case["id"] in seen or case["state"] not in {
            "available", "endpoint-only", "unknown-extent", "withheld",
        }:
            raise EvidenceError("invalid or repeated authored case")
        seen.add(case["id"])
        for endpoint in (case["caller"], case["target"]):
            if type(endpoint) is not int or not any(s["start"] == endpoint for s in sections):
                raise EvidenceError("authored endpoint lacks an exact section entry")
