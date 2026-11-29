#!/usr/bin/env python3
"""Validate D0 v1 design fixtures, including cross-record presentation invariants.

Requires the existing development tool fastjsonschema, pinned in
requirements/oracle-generation.txt. This is not an HTTP or runtime conformance test.
"""

from __future__ import annotations

import codecs
import copy
import json
import re
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import fastjsonschema

ROOT = Path(__file__).resolve().parent


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"could not load JSON fixture {path.relative_to(ROOT)}") from error


def check_validation_preview(value: dict | None, byte_count: str | None) -> None:
    if value is None or byte_count is None:
        raise ValueError("compared validation output requires byte counts and previews")
    total = int(byte_count)
    prefix = min(total, 128)
    if value["totalBytes"] != byte_count or value["prefixBytes"] != prefix or value["truncated"] != (total > prefix):
        raise ValueError("validation preview byte counts or truncation disagree")
    tokens = value["hex"].split() if value["hex"] else []
    canonical = "".join(("" if index == 0 else "\n" if index % 16 == 0 else " ") + token
                        for index, token in enumerate(tokens))
    if len(tokens) != prefix or any(not re.fullmatch(r"[0-9a-f]{2}", token) for token in tokens) or value["hex"] != canonical:
        raise ValueError("validation hexadecimal preview is not an exact canonical prefix")
    text_bytes = value["textBytes"]
    if (value["text"] is None) != (text_bytes is None):
        raise ValueError("validation preview text and consumed byte count disagree")
    if text_bytes is not None and (text_bytes > prefix or
            (prefix - text_bytes > 3 if value["truncated"] else text_bytes != prefix)):
        raise ValueError("validation UTF-8 preview has an invalid consumed byte count")
    expected_text = expected_bytes = None
    try:
        decoded = codecs.getincrementaldecoder("utf-8")("strict").decode(
            bytes.fromhex("".join(tokens)), final=not value["truncated"])
        expected_bytes = len(decoded.encode("utf-8"))
        def escape(character: str) -> str:
            special = {"\\": "\\\\", "\r": "\\r", "\n": "\\n\n", "\t": "\\t"}
            if character in special:
                return special[character]
            code = ord(character)
            if code <= 31 or 127 <= code <= 159 or unicodedata.category(character) in {"Cf", "Zl", "Zp"}:
                return ("\\U" + format(code, "08x")) if code > 65535 else ("\\u" + format(code, "04x"))
            return character
        expected_text = "".join(map(escape, decoded))
    except UnicodeDecodeError:
        pass
    if value["text"] != expected_text or text_bytes != expected_bytes:
        raise ValueError("validation text preview does not represent its hexadecimal prefix")


def check_validation_cases(data: dict) -> None:
    if data["reportType"] == "revision-validation" and data["state"] == "partial" and any(
            data.get(field) is not None for field in ("summary", "validationCases", "validationFailure")):
        raise ValueError("partial selected validation reports cannot infer results or case detail")
    value = data.get("validationCases")
    if value is None:
        return
    summary = data["summary"]
    total = int(value["totalInputs"])
    start = (value["page"] - 1) * 20
    pages = max(1, (total + 19) // 20)
    if value["totalPages"] != pages or value["page"] > pages or len(value["items"]) != min(20, max(0, total - start)):
        raise ValueError("validation case page count or window disagrees with its population")
    if value["previousPage"] != (value["page"] - 1 if value["page"] > 1 else None) or \
            value["nextPage"] != (value["page"] + 1 if value["page"] < pages else None):
        raise ValueError("validation case navigation leaves its captured window")
    if len({item["caseId"] for item in value["items"]}) != len(value["items"]) or value["sourceSha256"] != summary["sourceSha256"]:
        raise ValueError("validation case identity or source binding disagrees")
    behavior = value["normalOutcome"] == "behavior-checked"
    matched = int(value["matchedInputs"]) if value["matchedInputs"] is not None else None
    if behavior:
        if total == 0 or matched is None or matched > total or summary["casesCompared"] != value["totalInputs"] or \
                summary["result"] != ("passed" if matched == total else "failed"):
            raise ValueError("validation behavior counts or full comparison result disagree")
    elif matched is not None or summary["casesCompared"] != "0" or \
            summary["result"] != ("failed" if value["normalOutcome"] == "compile-failed" else "unknown"):
        raise ValueError("unobserved compile-only cases cannot become behavior success")
    page_matches = 0
    for index, item in enumerate(value["items"]):
        if int(item["ordinal"]) != start + index + 1:
            raise ValueError("validation case ordinals leave their captured page")
        flags = [item[key] for key in ("exitCodeMatches", "stdoutMatches", "stderrMatches")]
        counts = [item[key] for key in ("originalStdoutBytes", "rebuiltStdoutBytes", "originalStderrBytes", "rebuiltStderrBytes")]
        previews = [item[key] for key in ("originalStdoutPreview", "rebuiltStdoutPreview", "originalStderrPreview", "rebuiltStderrPreview")]
        if not behavior:
            expected = "compile-failed" if value["normalOutcome"] == "compile-failed" else "compile-only"
            if item["outcome"] != expected or any(field is not None for field in flags + counts + previews):
                raise ValueError("compile-only validation must preserve absent case observations")
            continue
        if any(flag is None for flag in flags):
            raise ValueError("compared validation cases require every comparison flag")
        for preview, count in zip(previews, counts, strict=True):
            check_validation_preview(preview, count)
        for flag, first, second in [(item["stdoutMatches"], previews[0], previews[1]),
                                    (item["stderrMatches"], previews[2], previews[3])]:
            same_prefix = first["totalBytes"] == second["totalBytes"] and first["hex"] == second["hex"]
            if flag and (not same_prefix or first["text"] != second["text"] or first["textBytes"] != second["textBytes"]):
                raise ValueError("equal validation streams have different prefixes")
            if not first["truncated"] and not second["truncated"] and flag != same_prefix:
                raise ValueError("complete validation previews contradict their comparison flag")
        same = all(flags)
        if item["outcome"] != ("matched" if same else "mismatch"):
            raise ValueError("validation case outcome contradicts its comparison flags")
        page_matches += int(same)
    if matched is not None and not page_matches <= matched <= page_matches + total - len(value["items"]):
        raise ValueError("validation case page contradicts the full matched count")
    indexed_pages = None
    comparison = value.get("comparisonIndex")
    if comparison is not None:
        if not behavior or matched is None or total > 10000:
            raise ValueError("complete mismatch indexes require a supported behavior population")
        bitmap = bytes.fromhex(comparison["mismatchBitmapHex"])
        if len(bitmap) != (total + 7) // 8:
            raise ValueError("mismatch bitmap length differs from the complete population")
        def mismatch(ordinal: int) -> bool:
            return bool(bitmap[ordinal // 8] & (1 << (ordinal % 8)))
        differences = [ordinal for ordinal in range(total) if mismatch(ordinal)]
        if any(mismatch(ordinal) for ordinal in range(total, len(bitmap) * 8)) or len(differences) != total - matched:
            raise ValueError("mismatch bitmap padding or complete count disagrees")
        if any(mismatch(int(item["ordinal"]) - 1) != (item["outcome"] == "mismatch") for item in value["items"]):
            raise ValueError("mismatch bitmap contradicts the observed page")
        indexed_pages = sorted({ordinal // 20 + 1 for ordinal in differences})
    names = ("firstMismatchPage", "previousMismatchPage", "nextMismatchPage")
    if not any(name in value for name in names):
        return  # Older v1 producers omitted mismatch navigation entirely.
    if not all(name in value for name in names):
        raise ValueError("mismatch navigation must be reported as a complete group")
    first, previous, following = (value[name] for name in names)
    if indexed_pages is not None and (first, previous, following) != (
            indexed_pages[0] if indexed_pages else None,
            next((page for page in reversed(indexed_pages) if page < value["page"]), None),
            next((page for page in indexed_pages if page > value["page"]), None)):
        raise ValueError("mismatch page navigation contradicts the complete bitmap")
    if matched is None or matched == total:
        if any(value[name] is not None for name in names):
            raise ValueError("uncompared or fully matching cases cannot have mismatch navigation")
        return
    if first is None:
        raise ValueError("mismatched observations require a first mismatch page")
    known = {value[name] for name in names if value[name] is not None}
    if any(page < first or page < 1 or page > pages for page in known) or \
            ((first < value["page"]) if previous is None else not (first < value["page"] and previous < value["page"])) or \
            (following is not None and following <= value["page"]) or (first > value["page"] and following != first):
        raise ValueError("mismatch navigation leaves or contradicts the selected window")
    page_mismatches = len(value["items"]) - page_matches
    if (page_mismatches > 0 and first > value["page"]) or (first == value["page"] and page_mismatches == 0):
        raise ValueError("first mismatch page contradicts the observed page")
    outside = total - matched - page_mismatches
    if len(known - {value["page"]}) > outside or (outside > 0 and previous is None and following is None):
        raise ValueError("mismatch navigation contradicts the number of unshown differences")

# #604's outcome index is deliberately narrower than the full fixture manifest.
# These expectations cannot be changed merely by relabeling a fixture in JSON.
OUTCOME_EXPECTATIONS = {
    "successful": ("report", {"/data/state": "available", "/data/acceptance": "accepted"}),
    "empty": ("jobs", {"/data/items": [], "/data/page/nextCursor": None}),
    "partial": ("report", {"/data/state": "partial", "/data/acceptance": "unknown"}),
    "interrupted": ("run", {"/data/state": "interrupted", "/data/terminalReason": "PROCESS_INTERRUPTED"}),
    "failed": ("run", {"/data/state": "failed", "/data/terminalReason": "FAILED"}),
    "denied": ("error", {"/error/code": "ORIGIN_DENIED", "/error/retryable": False}),
    "unsupported": ("report", {"/data/state": "unsupported", "/data/acceptance": "unknown"}),
}


def check_outcomes(manifest: dict, validate) -> None:
    """Require one safe, schema-valid wire document for each named web outcome."""
    index = load_json(ROOT / "outcomes.json")
    if index.get("version") != 1 or not isinstance(index.get("cases"), list):
        raise ValueError("outcome index must use version 1 and a cases array")
    cases = index["cases"]
    if len(cases) != len(OUTCOME_EXPECTATIONS) or {case.get("outcome") for case in cases} != set(OUTCOME_EXPECTATIONS):
        raise ValueError("outcome index must cover each required outcome exactly once")
    valid_files = {record["file"] for record in manifest["fixtures"] if record["valid"]}
    for case in cases:
        outcome = case["outcome"]
        filename = case.get("fixture")
        if set(case) != {"outcome", "fixture"} or not isinstance(filename, str) or not re.fullmatch(r"fixtures/[a-z0-9-]+\.json", filename):
            raise ValueError(f"{outcome}: invalid outcome fixture reference")
        if filename not in valid_files:
            raise ValueError(f"{outcome}: outcome fixture must be in the positive manifest")
        document = load_json(ROOT / filename)
        validate(document)
        check_semantics(document)
        kind, expectations = OUTCOME_EXPECTATIONS[outcome]
        if document["kind"] != kind:
            raise ValueError(f"{outcome}: expected {kind} document")
        for pointer, expected in expectations.items():
            value = document
            for segment in pointer.split("/")[1:]:
                value = value[segment]
            if value != expected:
                raise ValueError(f"{outcome}: {pointer} must be {expected!r}")
        # These fixtures are wire metadata, never host-specific test inputs or
        # bearer material. Runtime auth and actual binary payloads are out of scope.
        serialized = json.dumps(document, ensure_ascii=False)
        if re.search(r'"(?:csrfToken|password|secret|privatePath|binaryBytes|authorization)"\s*:', serialized, re.IGNORECASE):
            raise ValueError(f"{outcome}: outcome fixture contains credential or binary fields")
        if re.search(r"/home/|/Users/|[A-Za-z]:\\\\Users\\\\|-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{20,}", serialized):
            raise ValueError(f"{outcome}: outcome fixture contains a private path or credential")


def check_run(run: dict) -> None:
    """Match durable lifecycle metadata without inferring execution or acceptance."""
    reasons = {
        "queued": (None,), "running": (None,), "cancelling": (None,),
        "completed": ("COMPLETED", "NO_CHANGES"),
        "failed": ("FAILED", "REFUSED", "LIMIT_EXHAUSTED", "TIMED_OUT", "INFRASTRUCTURE_FAILED"),
        "cancelled": ("CANCELLED",), "interrupted": ("PROCESS_INTERRUPTED",),
    }
    if run["terminalReason"] not in reasons[run["state"]]:
        raise ValueError("attempt state and terminal reason disagree")
    if run["state"] == "queued" and run["startedAt"] is not None:
        raise ValueError("queued attempt has already started")
    if run["state"] in ("running", "completed") and run["startedAt"] is None:
        raise ValueError("running or completed attempt has no start timestamp")
    recovery = run.get("recovery")
    if recovery is not None:
        if run["previousRunId"] is None:
            raise ValueError("recovery attempt has no predecessor")
        if (recovery["mode"] == "retry") != (recovery["restores"] is None and recovery["checkpointSha256"] is None) \
                or (recovery["restores"] is None) != (recovery["checkpointSha256"] is None):
            raise ValueError("retry restores nothing; resume names its verified checkpoint and scope")


RECOVERY_REASONS = ("RECOVERY_REQUIRED", "SERVICE_STOPPED", "ATTEMPT_ACTIVE", "ATTEMPT_COMPLETED", "ATTEMPT_SUPERSEDED",
                    "ACTIVE_RUN", "WORKFLOW_UNAVAILABLE", "HARNESS_CHANGED", "INPUT_UNVERIFIED", "UPLOAD_CAPACITY",
                    "CAPACITY_UNAVAILABLE")
ATTEMPT_CONTROL_REASONS = {
    "cancel": ("RECOVERY_REQUIRED", "ATTEMPT_TERMINAL", "CANCEL_PENDING", "SERVICE_STOPPED", "NO_OWNED_WORKER", "RECEIPT_CAPACITY"),
    "retry": RECOVERY_REASONS,
    "resume": RECOVERY_REASONS + ("RESUME_UNSUPPORTED", "HARNESS_CHANGED", "CHECKPOINT_MISSING", "CHECKPOINT_MISMATCH",
                                  "CHECKPOINT_UNVERIFIED", "WORKSPACE_UNVERIFIED", "SESSION_QUARANTINED", "CLEANUP_UNVERIFIED"),
}


def check_attempt_controls(data: dict) -> None:
    """Eligibility is explicit per command; it never implies a reservation or a result."""
    for name in ("cancel", "retry", "resume"):
        if data[name]["available"] != (data[name]["reason"] is None):
            raise ValueError("attempt control availability and reason disagree")
        if data[name]["reason"] not in (None, *ATTEMPT_CONTROL_REASONS[name]):
            raise ValueError("attempt control reason belongs to another command")
    if (data["resumeRestores"] is None) == data["resume"]["available"]:
        raise ValueError("resume restoration scope requires an available resume")
    if data["cancel"]["available"] and data["state"] not in ("queued", "running"):
        raise ValueError("only queued or running attempts can be cancelled")
    recoverable = data["state"] in ("failed", "cancelled", "interrupted")
    for name in ("retry", "resume"):
        if data[name]["available"] and (not recoverable or data["successorRunId"] is not None):
            raise ValueError("only the latest unsuccessful attempt can be recovered")
    if data["successorRunId"] == data["runId"]:
        raise ValueError("an attempt cannot succeed itself")


def check_source_page(data: dict, version: str) -> None:
    items, page = data["items"], data["page"]
    if page["snapshotVersion"] != version or len(items) > min(page["limit"], data["totalFiles"]):
        raise ValueError("source page does not match its captured metadata")
    if len({item["fileId"] for item in items}) != len(items) or (page["nextCursor"] is not None and not 0 < len(items) < data["totalFiles"]):
        raise ValueError("source page has duplicate identities or an impossible continuation")
    if any(not part.strip() or part in (".", "..") or len(part.encode("utf-16-le")) // 2 > 255
           for item in items for part in item["displayName"].split("/")):
        raise ValueError("source display label is not a portable relative name")


def check_directory(data: dict) -> None:
    def label_ok(label):
        # Match Kotlin Char.isWhitespace; Python strip additionally removes U+0085.
        return label is not None and re.search(r"[^\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]", label) is not None and label not in (".", "..")

    items, page, total = data["items"], data["page"], data["totalChildren"]
    count = data["sourceFileCount"]
    if page["snapshotVersion"] != data["metadataVersion"] or len(items) > page["limit"] or not len(items) <= total <= count:
        raise ValueError("directory page identity or bounds are inconsistent")
    if page["nextCursor"] is not None and len(items) >= total:
        raise ValueError("a complete directory page cannot continue")
    identities = [item["fileId"] if item["kind"] == "file" else item["directoryId"] for item in items]
    if len(set(identities)) != len(items) or len({item["displayName"] for item in items}) != len(items):
        raise ValueError("directory children must have unique identities and names")
    crumbs, depth = data["breadcrumbs"], data["depth"]
    child_count = 0
    for index, item in enumerate(items):
        label = item["displayName"]
        if not label_ok(label):
            raise ValueError("invalid directory child label")
        child_count += 1 if item["kind"] == "file" else item["sourceFileCount"]
        if item["kind"] == "directory" and any(crumb["directoryId"] == item["directoryId"] for crumb in crumbs):
            raise ValueError("directory child cannot be an ancestor")
        if index:
            previous = items[index - 1]
            # Kotlin and JavaScript compare UTF-16 code units, including astral labels.
            if not ((previous["kind"] == "directory" and item["kind"] == "file") or
                    (previous["kind"] == item["kind"] and previous["displayName"].encode("utf-16-be", "surrogatepass") < label.encode("utf-16-be", "surrogatepass"))):
                raise ValueError("directory children are out of order")
    if child_count > count or (len(items) == total and child_count != count):
        raise ValueError("directory descendant commitments are inconsistent")
    if len(crumbs) != 1 + min(depth, 31) or data["omittedAncestors"] != max(0, depth - 31):
        raise ValueError("directory breadcrumb bounds are inconsistent")
    if crumbs[0] != {"directoryId": "root", "displayName": None} or len({c["directoryId"] for c in crumbs}) != len(crumbs):
        raise ValueError("directory breadcrumb root or identity is inconsistent")
    if crumbs[-1] != {"directoryId": data["directoryId"], "displayName": data["displayName"]}:
        raise ValueError("directory breadcrumb does not identify this directory")
    if any(not label_ok(c["displayName"]) for c in crumbs[1:]):
        raise ValueError("invalid directory breadcrumb label")
    if depth == 0:
        if data["directoryId"] != "root" or data["parentDirectoryId"] is not None or data["displayName"] is not None:
            raise ValueError("directory root identity is inconsistent")
    elif data["directoryId"] == "root" or data["displayName"] is None or data["parentDirectoryId"] != crumbs[-2]["directoryId"]:
        raise ValueError("directory parent identity is inconsistent")


def check_source_diff(data: dict) -> None:
    counts, items, page = data["counts"], data["items"], data["page"]
    if counts["added"] + counts["removed"] + counts["modified"] + counts["renamed"] != data["totalChanged"]:
        raise ValueError("source diff change counts disagree with the changed total")
    if len(items) > page["limit"] or len(items) > data["totalChanged"]:
        raise ValueError("source diff page exceeds its limit or changed total")
    for item in items:
        for side, revision in (("baseFile", "base"), ("headFile", "head")):
            entry = item[side]
            if entry is not None and entry["commitment"] == "source-input" and entry["sizeBytes"] is None:
                raise ValueError("source diff input entry lacks its committed size")
        if item["status"] == "renamed" and item["baseFile"]["sha256"] != item["headFile"]["sha256"]:
            raise ValueError("source diff renames require identical recorded digests")
        if item["status"] == "modified" and (item["baseFile"]["displayName"] != item["headFile"]["displayName"]
                                             or (item["baseFile"]["sha256"] == item["headFile"]["sha256"]
                                                 and item["baseFile"]["declaredUtf8Text"] == item["headFile"]["declaredUtf8Text"])):
            raise ValueError("source diff modification must keep its path and change its digest or declared content kind")


def check_source_file_diff(data: dict) -> None:
    hunks = data["hunks"]
    end = data["hunkOffset"] + len(hunks)
    if data["nextHunk"] is not None and data["nextHunk"] != end:
        raise ValueError("source diff continuation does not follow this page")
    if (data["nextHunk"] is None) != (end == data["totalHunks"] or data["totalHunks"] == 0):
        raise ValueError("source diff hunk pages disagree with the total")
    if data["representation"] == "text" and data["totalHunks"] > 0 and not hunks:
        raise ValueError("source diff text page has no hunks")
    for hunk in hunks:
        base, head = hunk["baseStart"], hunk["headStart"]
        for line in hunk["lines"]:
            if line["baseLine"] is not None:
                if line["baseLine"] != base or base > data["baseLines"]:
                    raise ValueError("source diff base line numbers are not sequential within the file")
                base += 1
            if line["headLine"] is not None:
                if line["headLine"] != head or head > data["headLines"]:
                    raise ValueError("source diff head line numbers are not sequential within the file")
                head += 1
            shown = len(line["text"].encode("utf-16-le", "surrogatepass")) // 2
            if line["characters"] < shown or line["truncated"] != (line["characters"] > shown):
                raise ValueError("source diff truncation marker disagrees with the line length")
        if base - hunk["baseStart"] != hunk["baseCount"] or head - hunk["headStart"] != hunk["headCount"]:
            raise ValueError("source diff hunk counts disagree with its lines")


def check_source_chunk(data: dict) -> None:
    size, offset, length = int(data["sizeBytes"]), int(data["offsetBytes"]), int(data["lengthBytes"])
    end = offset + length
    if size > 8388608 or length > 131072 or end > size or not ((offset == 0 and length == 0) if size == 0 else (offset < size and length > 0)):
        raise ValueError("source chunk byte range exceeds its limits")
    if data["completeFile"] != (offset == 0 and end == size):
        raise ValueError("source chunk completeness is inconsistent")
    if not ((data["nextOffsetBytes"] is not None and int(data["nextOffsetBytes"]) == end) if end < size else data["nextOffsetBytes"] is None):
        raise ValueError("source chunk continuation is inconsistent")
    if data["representation"] == "hex":
        if data["fallbackReason"] is None or any(data[key] is not None for key in ("firstLine", "startsMidLine", "endsMidLine")):
            raise ValueError("hex fallback must not invent text line positions")
        if re.fullmatch(r"[0-9a-f]*", data["text"]) is None or len(data["text"]) != 2 * length:
            raise ValueError("hex fallback byte length is inconsistent")
    else:
        if len(data["text"].encode("utf-8")) != length or data["fallbackReason"] is not None or any(data[key] is None for key in ("firstLine", "startsMidLine", "endsMidLine")):
            raise ValueError("UTF-8 source byte length or line metadata is inconsistent")
        first = int(data["firstLine"])
        if first < 1 or first > offset + 1 or (offset == 0 and (first != 1 or data["startsMidLine"])) or (offset > 0 and first == 1 and not data["startsMidLine"]):
            raise ValueError("UTF-8 source start line is inconsistent")
        if data["endsMidLine"] != (end < size and not data["text"].endswith("\n")):
            raise ValueError("UTF-8 source end line is inconsistent")


def check_job_label(label) -> None:
    if isinstance(label, str) and (label.strip() != label or any(ord(c) < 32 or ord(c) == 127 or ord(c) in (0x2028, 0x2029) for c in label)):
        raise ValueError("a job label must be printable and unpadded")


def check_source_search(data: dict) -> None:
    page, limits, scope, progress, query = data["page"], data["limits"], data["scope"], data["progress"], data["query"]
    items = data["items"]
    if page["snapshotVersion"] != data["metadataVersion"] or page["limit"] != limits["maxResults"] or len(items) > page["limit"]:
        raise ValueError("source search page does not match its captured metadata or result bound")
    complete = data["status"] == "complete"
    if complete != (data["stopReason"] is None) or complete != (page["nextCursor"] is None):
        raise ValueError("source search completeness, stop reason and continuation disagree")
    if (progress["remainingFiles"] == 0) != complete or progress["remainingFiles"] > scope["searchableFiles"]:
        raise ValueError("source search remaining file count disagrees with completeness")
    if scope["searchableFiles"] + scope["notViewable"] + scope["declaredBinary"] + scope["tooLarge"] != scope["filesInScope"]:
        raise ValueError("source search scope counts do not partition the files in scope")
    # A page that stops inside a file counts that file as both scanned and remaining.
    if progress["unsearchableText"] > progress["scannedFiles"] or \
            progress["scannedFiles"] + progress["unavailableFiles"] + progress["remainingFiles"] > scope["searchableFiles"] + (0 if complete else 1) or \
            int(progress["scannedBytes"]) > int(limits["maxScannedBytes"]):
        raise ValueError("source search progress exceeds its scope or byte bound")
    gaps = data["coverageGaps"]
    if gaps["unsearchableText"] < progress["unsearchableText"] or gaps["unavailableFiles"] < progress["unavailableFiles"] or \
            gaps["unsearchableText"] + gaps["unavailableFiles"] > scope["searchableFiles"]:
        raise ValueError("source search cumulative coverage gaps disagree with this page or scope")
    identifier = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
    if query["match"] == "symbol" and identifier.fullmatch(query["text"]) is None:
        raise ValueError("symbol search requires an identifier query")
    seen, previous = set(), None
    for item in items:
        line, column = int(item["line"]), int(item["column"])
        offset, line_offset = int(item["offsetBytes"]), int(item["lineOffsetBytes"])
        if line < 1 or column < 1 or line_offset > offset or (line == 1) != (line_offset == 0):
            raise ValueError("source search position is inconsistent")
        if any("\n" in item[key] for key in ("before", "match", "after")):
            raise ValueError("source search context crosses a line")
        before, after = len(item["before"]), len(item["after"])
        if before > 80 or after > 80 or (item["truncatedBefore"] and before != 80) or (item["truncatedAfter"] and after != 80) or \
                (column - 1 < before) or (not item["truncatedBefore"] and column - 1 != before):
            raise ValueError("source search context bounds are inconsistent")
        if (query["caseSensitive"] and item["match"] != query["text"]) or len(item["match"]) != len(query["text"]):
            raise ValueError("source search match does not represent its query")
        if query["match"] == "symbol" and (re.search(r"[A-Za-z0-9_]$", item["before"]) or re.match(r"[A-Za-z0-9_]", item["after"])):
            raise ValueError("symbol match is not bounded by non-identifier characters")
        key = item["displayName"].encode("utf-16-be", "surrogatepass")
        if previous is not None and previous["fileId"] == item["fileId"]:
            if previous["displayName"] != item["displayName"] or offset < int(previous["offsetBytes"]) + len(previous["match"].encode("utf-8")):
                raise ValueError("source search matches in one file overlap or are out of order")
        elif item["fileId"] in seen or (previous is not None and previous["displayName"].encode("utf-16-be", "surrogatepass") >= key):
            raise ValueError("source search files are repeated or out of canonical order")
        seen.add(item["fileId"])
        previous = item


ARTIFACT_FAMILY_CODES = {"exploration-report": "exploration", "progress-journal": "progress", "source-manifest": "manifest",
                         "build-contract": "contract", "source-archive": "archive"}
# Server-produced reports are served only through the shared redacted report projection.
REDACTED_ARTIFACT_FAMILIES = {"exploration-report", "progress-journal"}


def check_artifact_href(item: dict) -> None:
    suffix = "/api/v1/jobs/" + item["binding"]["jobId"] + "/artifacts/" + item["artifactId"] + "/content"
    if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*" + re.escape(suffix), item["contentHref"]):
        raise ValueError("artifact content link belongs to another resource")


def check_catalog_artifact(item: dict) -> None:
    """Catalog entries carry both optional fields; a verified digest needs a revision-checked family."""
    check_artifact_href(item)
    if ("family" in item) != ("verification" in item):
        raise ValueError("catalog artifact family and verification must appear together")
    if "family" not in item:
        return
    if "content" not in item:
        raise ValueError("catalog artifact does not name its served content projection")
    report = item["family"] in REDACTED_ARTIFACT_FAMILIES
    if (item["content"]["projection"] == "verbatim") == report:
        raise ValueError("report artifact content must be redacted or unavailable; source content is verbatim")
    code = ARTIFACT_FAMILY_CODES[item["family"]]
    if not re.fullmatch(re.escape(code) + r"_[a-f0-9]{32}_" + re.escape(item["sha256"]), item["artifactId"]):
        raise ValueError("catalog artifact identity does not bind its family and digest")
    if item["binding"]["runId"] is None:
        raise ValueError("catalog artifacts belong to one attempt")
    if item["verification"] == "source-inventory-checked" and (item["family"] not in ("source-manifest", "build-contract")
                                                          or item["binding"]["revisionId"] is None):
        raise ValueError("only revision-bound source metadata can be verified against a revision commitment")


def check_source_archive(data: dict) -> None:
    archive, verification = data["archive"], data["verification"]
    if archive["state"] == "present":
        if not re.fullmatch(r"archive_[a-f0-9]{32}_" + re.escape(archive["sha256"]), archive["artifactId"]):
            raise ValueError("source archive identity does not bind its digest")
        check_artifact_href({"binding": data["binding"], "artifactId": archive["artifactId"], "contentHref": archive["contentHref"]})
    if (archive["state"] == "present") != (verification["state"] not in ("missing", "too-large")) or \
            (archive["state"] != "present" and verification["state"] != archive["state"]):
        raise ValueError("source archive verification state disagrees with the retained archive")
    if verification["state"] == "stale" and verification["previousVerifiedSha256"] == archive["sha256"]:
        raise ValueError("a stale verification names a different archive")
    if data["git"]["state"] == "mapped":
        mapping = data["git"]["mapping"]
        if mapping["revisionId"] != data["binding"]["revisionId"] or mapping["sourceSha256"] != data["sourceSha256"]:
            raise ValueError("Git mapping belongs to another revision")


def check_structure(kind: str, data: dict) -> None:
    """Recorded program structure: explicit unavailable states, exact selectors and derived evidence classes."""
    if data["model"]["state"] != data["state"] or data["model"]["stateReason"] != data["stateReason"]:
        raise ValueError("structure state must restate the program model record state")
    if len({item["id"] for item in data["capabilities"]}) != len(data["capabilities"]):
        raise ValueError("structure capabilities repeat a fact family")
    if kind == "functionInventory":
        rows, pages = data["items"], [data["page"]]
    elif kind == "moduleInventory":
        rows, pages = [], [data["page"]]
        if (data["totalModules"] is None and data["items"]) or (data["totalModules"] is not None and len(data["items"]) > data["totalModules"]):
            raise ValueError("module rows exceed the recorded module plan")
        if any(item["selector"] not in (None, item["moduleId"]) for item in data["items"]):
            raise ValueError("module selectors must be the recorded module identity")
    elif kind == "moduleDetail":
        owned = data["owned"]
        if (data["module"] is None) != (owned is None):
            raise ValueError("module detail and owned entities must be recorded together")
        rows, pages = (owned["items"], [owned["page"]]) if owned else ([], [])
        if owned and (len(owned["items"]) > owned["total"] or any(item["kind"] != owned["kind"] for item in owned["items"])):
            raise ValueError("owned entity page disagrees with its kind or total")
    elif kind == "entityDetail":
        rows, pages = ([data["entity"]] if data["entity"] else []), []
    else:
        rows, pages = [], []
    if data["state"] != "available" and (rows or data["recoveryAssessment"] != "not-recorded"):
        raise ValueError("unavailable program records cannot present entities or an assessment")
    for page in pages:
        if page["snapshotVersion"] != data["structureVersion"]:
            raise ValueError("structure pages must be bound to the structure version")
    for row in rows:
        if row["selector"] not in (None, row["entityId"]):
            raise ValueError("entity selectors must be the recorded entity identity")
        if not row["recorded"]:
            continue
        if (row["evidenceState"] == "excluded") != (row["ownership"] == "unowned"):
            raise ValueError("excluded entities are exactly those the plan assigns to no module")
        if (row["ownership"] == "owned") != (row["moduleId"] is not None):
            raise ValueError("an owning module is recorded exactly for owned entities")
    if kind == "functionInventory" and data["totalFunctions"] is not None and not len(rows) <= data["matchedFunctions"] <= data["totalFunctions"]:
        raise ValueError("matched functions must lie within the recorded total")
    if kind == "entityDetail" and data["entity"]:
        entity = data["entity"]
        if (entity["kind"] == "function") != (entity["calls"] is not None):
            raise ValueError("call references belong only to functions")
        for references in (entity["calls"], entity["calledBy"], entity["referencedGlobals"], entity["referencedBy"], entity["collisions"]):
            if references and (len(references["items"]) > references["total"] or any(
                    item["resolution"] != "recorded" and item["selector"] is not None for item in references["items"])):
                raise ValueError("unrecorded references cannot carry a selector")
        if any(text["recorded"] != (text["preview"] is not None) for text in entity["texts"]):
            raise ValueError("text previews exist exactly for recorded fields")


def check_neighborhood(data: dict) -> None:
    """Bounded graphs: edges join included nodes, and a complete neighborhood omits nothing."""
    neighborhood = data["neighborhood"]
    if neighborhood is None:
        return
    nodes, edges, completeness = neighborhood["nodes"], neighborhood["edges"], neighborhood["completeness"]
    if [node["index"] for node in nodes] != list(range(len(nodes))) or nodes[0]["depth"] != 0:
        raise ValueError("graph nodes must be numbered in discovery order from the focus")
    center, query = nodes[0], data["query"]
    if center["selector"] != query["focus"] or center["kind"] != ("function" if query["view"] == "calls" else "module") \
            or center.get("entityId" if query["view"] == "calls" else "moduleId") != query["focus"]:
        raise ValueError("the graph center must be the recorded function or module named by the focus")
    if any(node["selector"] not in (None, node.get("entityId", node.get("moduleId"))) for node in nodes):
        raise ValueError("graph selectors must be the recorded identity")
    for edge in edges:
        if edge["source"] >= len(nodes) or edge["target"] >= len(nodes):
            raise ValueError("graph edges must join included nodes")
        if (edge["resolution"] == "no-record") != (nodes[edge["target"]]["kind"] == "unrecorded-function"):
            raise ValueError("only edges to unrecorded targets lack a record")
    for node in nodes:
        for direction, side in (("outgoing", "source"), ("incoming", "target")):
            shown = sum(1 for edge in edges if edge[side] == node["index"])
            if node[direction]["shown"] != shown or shown > node[direction]["total"]:
                raise ValueError("graph node degrees disagree with the included edges")
    reasons = completeness["reasons"]
    if (completeness["state"] == "complete") != (not reasons):
        raise ValueError("a truncated neighborhood must name its limit")
    totals = [completeness[key] for key in ("reachableNodes", "reachableEdges", "omittedNodes", "omittedEdges", "edgesBeyondDepth", "filteredEdges")]
    if ("VISIT_LIMIT" in reasons) != any(value is None for value in totals) or ("VISIT_LIMIT" in reasons and any(value is not None for value in totals)):
        raise ValueError("unknown totals are reported exactly when exploration stopped at its bound")
    if completeness["reachableNodes"] is not None:
        if completeness["omittedNodes"] != completeness["reachableNodes"] - len(nodes) or completeness["omittedEdges"] != completeness["reachableEdges"] - len(edges):
            raise ValueError("omitted counts must equal the reachable totals less the included items")
        if completeness["state"] == "complete" and (completeness["omittedNodes"] or completeness["omittedEdges"]):
            raise ValueError("a complete neighborhood cannot omit nodes or edges")


def check_measure(measure: dict, unit: str) -> None:
    """Only measured results carry a measurement; other states never present a value."""
    if measure["state"] == "measured":
        if measure["numerator"] is None or measure["denominator"] is None or (unit == "ratio" and measure["value"] is None):
            raise ValueError("a measured result states its numerator, denominator and recorded value")
    elif measure["value"] is not None and not (measure["state"] in ("unmeasured", "failed") and unit == "ratio"):
        raise ValueError("an unmeasured or unknown result cannot present a value")
    if measure["state"] != "measured" and measure["reason"] is None:
        raise ValueError("a result that is not measured must state why")


def check_offset_page(page: dict, count: int, total) -> None:
    """A structure page starts at a multiple of its limit below the total: a continued page is full and its cursor names
    the next such offset, and a final page holds the rows that remain after the last multiple below the total."""
    limit, cursor = page["limit"], page["nextCursor"]
    if cursor is not None:
        match = re.fullmatch(r"([a-f0-9]{64})_(0|[1-9][0-9]{0,6})_[a-f0-9]{32}", cursor)
        if match is None or match.group(1) != page["snapshotVersion"]:
            raise ValueError("a structure page continues at a cursor signed for its own snapshot")
        offset = int(match.group(2))
        if count != limit or offset < limit or offset % limit or (total is not None and offset >= total):
            raise ValueError("a continued structure page is full and continues within its total")
    elif total is not None and count != (0 if total == 0 else (total - 1) % limit + 1):
        raise ValueError("a final structure page holds exactly the rows remaining in its total")


def check_scorecard(data: dict) -> None:
    card = data["scorecard"]
    if card is None:
        return
    for metric in card["metrics"] + [item["metric"] for item in card["modules"]["items"]]:
        check_measure(metric, metric["unit"])
        if metric["state"] == "unmeasured" and metric["value"] is not None and metric["reason"] != "EMPTY_POPULATION":
            raise ValueError("only an empty population keeps its recorded placeholder value")
    if card["modules"]["page"]["snapshotVersion"] != data["structureVersion"]:
        raise ValueError("scorecard pages must be bound to the structure version")
    check_offset_page(card["modules"]["page"], len(card["modules"]["items"]), card["modules"]["total"])
    # The rows are the available plan's modules, counted by the scope; without an available plan there are none.
    total = card["modules"]["total"]
    if (card["scope"]["modules"] is not None) != (data["plan"]["state"] == "available") or total != card["scope"]["modules"] or \
            (total is None and (card["modules"]["items"] or card["modules"]["page"]["nextCursor"] is not None)):
        raise ValueError("scorecard module rows are counted exactly when the plan is available")


# Every identity blocks deltas, including the scope: the entity population and the module plan.
BLOCKING_COMPARISON_CHECKS = frozenset(("input-binary", "reconstruction-profile", "confidence-schema",
                                        "score-interpretation", "score-formula", "model-schema",
                                        "entity-population", "module-plan"))


def exact_difference(current: str, baseline: str) -> str:
    """The producer's exact difference: the wider operand scale, written plainly, with zero written as 0."""
    def scaled(text: str):
        match = re.fullmatch(r"(-?)([0-9]+)(?:\.([0-9]+))?", text)
        if match is None:
            raise ValueError("a measured operand must be exact decimal text")
        fraction = match.group(3) or ""
        units = int(match.group(2) + fraction)
        return (-units if match.group(1) else units), len(fraction)
    (a, a_scale), (b, b_scale) = scaled(current), scaled(baseline)
    scale = max(a_scale, b_scale)
    units = a * 10 ** (scale - a_scale) - b * 10 ** (scale - b_scale)
    if units == 0:
        return "0"
    digits = str(abs(units)).rjust(scale + 1, "0")
    text = digits if scale == 0 else digits[:-scale] + "." + digits[-scale:]
    return "-" + text if units < 0 else text


def expected_delta(state: str, current, baseline) -> dict:
    """The delta the producer derives from two measures of one row."""
    empty = {"value": None, "numerator": None, "denominator": None}
    if current is None or baseline is None:
        return {"state": "not-comparable", "reason": "MODULE_NOT_IN_BOTH_PLANS", **empty}
    if state != "compatible":
        return {"state": "withheld", "reason": "INCOMPATIBLE_BASELINE", **empty}
    for side, measure in (("CURRENT", current), ("BASELINE", baseline)):
        if measure["state"] != "measured":
            return {"state": "not-comparable", "reason": side + "_" + measure["state"].upper().replace("-", "_"), **empty}
    exact = lambda key: None if current[key] is None or baseline[key] is None else exact_difference(current[key], baseline[key])
    return {"state": "computed", "reason": None, "value": exact("value"), "numerator": exact("numerator"),
            "denominator": exact("denominator")}


def check_comparison_side(side: dict, values: dict) -> None:
    """A side's identity check values are the ones its own model, plan and confidence records state."""
    available = side["confidence"]["state"] == "available"
    scope, model = side["scope"], side["model"]
    if (scope is not None) != available or (side["confidence"]["schemaVersion"] is not None) != available:
        raise ValueError("a side carries a scorecard scope and confidence schema exactly when its scorecard is available")
    if scope is not None:
        if scope["modelSha256"] != model["sha256"] or scope["modelSchemaVersion"] != (model["schemaVersion"] or 1):
            raise ValueError("a side's scorecard scope must name its own model record")
        if values.get("input-binary") != scope["inputSha256"]:
            raise ValueError("the input-binary check must state each recorded scope's input")
        if (scope["modules"] is not None) != (side["plan"]["state"] == "available"):
            raise ValueError("a side's scope counts modules exactly when its plan is available")
    if values.get("model-schema") != (None if model["schemaVersion"] is None else str(model["schemaVersion"])):
        raise ValueError("the model-schema check must state each side's model record schema")
    if values.get("confidence-schema") != (str(side["confidence"]["schemaVersion"]) if available else None):
        raise ValueError("the confidence-schema check must state each side's confidence record schema")
    if any((values.get(key) is not None) != available for key in ("score-interpretation", "score-formula")):
        raise ValueError("score identities are recorded exactly when a side's scorecard is available")
    if values.get("module-plan") != (side["plan"]["sha256"] if side["plan"]["state"] == "available" else None):
        raise ValueError("the module-plan check must state each side's available plan record")


def check_comparison_identities(data: dict) -> None:
    """Each blocking identity is checked exactly once and every check states the values each side's records carry."""
    checks, state = data["compatibility"]["checks"], data["compatibility"]["state"]
    ids = [check["id"] for check in checks]
    if len(set(ids)) != len(ids) or not BLOCKING_COMPARISON_CHECKS <= set(ids):
        raise ValueError("a comparison states every blocking identity check exactly once")
    for check in checks:
        if check["blocking"] != (check["id"] in BLOCKING_COMPARISON_CHECKS):
            raise ValueError("only the fixed identity checks block deltas")
        recorded = check["current"] is not None and check["baseline"] is not None
        if (check["state"] == "not-recorded") == recorded:
            raise ValueError("an identity check is not recorded exactly when a side records no value")
        # Each value renders its identity unambiguously (the population names its digest), so equal text is a match.
        if recorded and (check["state"] == "match") != (check["current"] == check["baseline"]):
            raise ValueError("an identity check matches exactly when its recorded values are equal")
    for side in ("current", "baseline"):
        check_comparison_side(data[side], {check["id"]: check[side] for check in checks})
    if (state == "unavailable") != (data["current"]["scope"] is None or data["baseline"]["scope"] is None):
        raise ValueError("a comparison is unavailable exactly when a side has no scorecard scope")


def check_comparison(data: dict) -> None:
    check_comparison_identities(data)
    state = data["compatibility"]["state"]
    blocked = any(check["blocking"] and check["state"] != "match" for check in data["compatibility"]["checks"])
    if (state == "incompatible") != (blocked and state != "unavailable"):
        raise ValueError("compatibility must follow the blocking identity checks")
    modules, page = data["modules"], data["modules"]["page"]
    items = modules["items"]
    if data["current"]["structureVersion"] != data["structureVersion"] or page["snapshotVersion"] != data["structureVersion"]:
        raise ValueError("comparison module pages must be bound to the current structure version")
    if len(items) > page["limit"] or len(items) > modules["total"] or (page["nextCursor"] is not None and not items):
        raise ValueError("a comparison module page exceeds its bound or continues without rows")
    check_offset_page(page, len(items), modules["total"])
    if state == "unavailable":
        if data["metrics"] or modules["total"] or page["nextCursor"] is not None:
            raise ValueError("an unavailable scorecard cannot be compared")
    else:
        # Both scopes are recorded here; a side whose plan is not available (an unset count) contributes no modules.
        current, baseline = (data[side]["scope"]["modules"] or 0 for side in ("current", "baseline"))
        total = modules["total"]
        if total < max(current, baseline) or total > current + baseline:
            raise ValueError("comparison module total is outside the union bounds of the recorded plans")
        # The union partitions into modules in both plans and those in only one; a page lists no more of a part than exists.
        parts = {"both": current + baseline - total, "current-only": total - baseline, "baseline-only": total - current}
        if any(sum(item["presence"] == presence for item in items) > size for presence, size in parts.items()):
            raise ValueError("a comparison page lists more modules of a plan membership than the recorded plans hold")
    if len({item["id"] for item in data["metrics"]}) != len(data["metrics"]) or len({item["moduleId"] for item in items}) != len(items):
        raise ValueError("a comparison lists each measure and module once")
    for item in items:
        presence = "both" if item["current"] and item["baseline"] else "current-only" if item["current"] else \
            "baseline-only" if item["baseline"] else None
        if item["presence"] != presence or (item["selector"] is not None and item["selector"] != item["moduleId"]):
            raise ValueError("a module row's presence and selector follow its recorded sides")
    rows = [(item["current"], item["baseline"], item["delta"], item["unit"]) for item in data["metrics"]] + [
        (item["current"], item["baseline"], item["delta"], "ratio") for item in items]
    for current, baseline, delta, unit in rows:
        for measure in (current, baseline):
            if measure is not None:
                check_measure(measure, unit)
        if delta != expected_delta(state, current, baseline):
            raise ValueError("a delta must be the producer's exact difference, withholding or reason for its measures")


def check_semantics(document: dict) -> None:
    """Check relationships JSON Schema cannot express with portable draft-07."""
    kind = document["kind"]
    data = document.get("data", {})
    if kind in ("functionInventory", "moduleInventory", "moduleDetail", "entityDetail", "structureNeighborhood", "structureScorecard"):
        check_structure(kind, data)
        if kind == "structureNeighborhood":
            check_neighborhood(data)
        if kind == "structureScorecard":
            check_scorecard(data)
        return
    if kind == "scorecardComparison":
        check_comparison(data)
        return
    if kind == "validationHistory":
        if data["state"] != "recorded":
            if any(data[key] is not None for key in ("graphSha256", "corpusSha256", "page", "totalPages", "previousPage", "nextPage")) or data["items"]:
                raise ValueError("unrecorded validation history cannot invent a population or snapshot")
            return
        page, total = data["page"], data["totalPages"]
        if page is None or total is None or page > total or data["graphSha256"] is None or data["corpusSha256"] is None:
            raise ValueError("validation history requires its recorded graph and page")
        if data["previousPage"] != (page - 1 if page > 1 else None) or data["nextPage"] != (page + 1 if page < total else None):
            raise ValueError("validation history navigation disagrees with its page")
        if len({(item["ownerKind"], item["ownerId"]) for item in data["items"]}) != len(data["items"]):
            raise ValueError("validation history repeats an owner")
        for item in data["items"]:
            if item["canInspect"] != (item["hasReceipt"] and not item["identityWithheld"]):
                raise ValueError("validation inspection requires a recorded receipt and disclosed identity")
            if item["ownerKind"] == "run-failure":
                if not item["hasReceipt"] or item["normalOutcome"] is not None or item.get("failureKind") is None:
                    raise ValueError("failed operation discovery requires its own failure binding")
            elif item.get("failureKind") is not None or item["hasReceipt"] != (item["normalOutcome"] is not None):
                raise ValueError("normal operation discovery cannot borrow a failure binding")
            if any((item[key] is not None) != item["canInspect"] for key in ("candidateId", "sourceSha256", "corpusSha256")):
                raise ValueError("validation owner commitments must follow inspection availability")
    elif kind == "error":
        error = document["error"]
        recovery = error.get("recovery")
        if (error["code"] == "EVENT_GAP") != (recovery is not None):
            raise ValueError("event gap recovery must accompany only EVENT_GAP")
        if recovery is not None:
            if error["retryable"] or error["retryAfterMs"] is not None:
                raise ValueError("event gaps require reconciliation, not blind retry")
            if recovery["oldestCursor"] is not None and recovery["latestCursor"] is None:
                raise ValueError("event gap boundary is incomplete")
            suffix = "/api/v1/jobs/" + recovery["jobId"] + "/runs/" + recovery["runId"] + "/snapshot"
            if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*" + re.escape(suffix), recovery["snapshotHref"]):
                raise ValueError("event gap snapshot belongs to another resource")
    elif kind == "uploadProgress":
        if int(data["receivedBytes"]) > 33554433 or (data["totalBytes"] is not None and int(data["totalBytes"]) > 33554432):
            raise ValueError("upload progress exceeds the request ceiling")
        if (data["state"] == "published") != (data["jobId"] is not None):
            raise ValueError("upload publication identity is inconsistent")
    elif kind == "sourceCatalog":
        check_source_page(data, data["manifestSha256"])
    elif kind == "revisionSources":
        check_source_page(data, data["metadataVersion"])
    elif kind == "revisionDirectory":
        check_directory(data)
    elif kind == "sourceChunk":
        check_source_chunk(data)
    elif kind == "sourceSearch":
        check_source_search(data)
    elif kind == "sourceDiff":
        check_source_diff(data)
    elif kind == "sourceFileDiff":
        check_source_file_diff(data)
    elif kind == "sourceArchive":
        check_source_archive(data)
    elif kind == "operation" and data["action"] == "archive.verify":
        if data["repositoryId"] is not None or data["worktreeId"] is not None or data["resultObjectId"] is not None:
            raise ValueError("archive verification has no repository, worktree or Git result object")
    elif kind == "artifact":
        check_catalog_artifact(data)
    elif kind == "artifacts":
        binding, items = data["binding"], data["items"]
        if binding["revisionId"] is not None and binding["runId"] is None:
            raise ValueError("artifact revision filter requires its attempt filter")
        if len(items) > data["page"]["limit"] or len({item["artifactId"] for item in items}) != len(items):
            raise ValueError("artifact page exceeds its limit or repeats an identity")
        for item in items:
            check_catalog_artifact(item)
            if "family" not in item or item["family"] not in data["catalogedFamilies"]:
                raise ValueError("artifact catalog entry is outside the cataloged families")
            if item["binding"]["jobId"] != binding["jobId"] or any(
                    binding[key] is not None and item["binding"][key] != binding[key] for key in ("runId", "revisionId")):
                raise ValueError("artifact catalog entry is outside its filter")
    elif kind == "revisionFile":
        path = data["item"]["displayName"]
        for part in path.split("/"):
            if part in (".", "..") or len(part.encode("utf-16-le", "surrogatepass")) // 2 > 255 or re.search(r"[^\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]", part) is None:
                raise ValueError("invalid recorded source path component")
        if (data["parentDirectoryId"] == "root") != ("/" not in path):
            raise ValueError("recorded source parent is inconsistent")
    elif kind == "jobDeletionPreview":
        if data["deletable"] != (len(data["protections"]) == 0):
            raise ValueError("a deletion preview is deletable exactly when no protection applies")
        check_job_label(data["label"])
    elif kind == "storageSummary":
        if data["complete"] and data["uninspectedEntries"] != "0":
            raise ValueError("a complete storage summary cannot have uninspected entries")
    elif kind in ("job", "jobOrganizationRequest"):
        check_job_label(data.get("label"))
    elif kind == "recovery":
        candidates = data["retainedUploadStages"] + data["retainedMetadataFiles"]
        if candidates > 128 or candidates > data["scannedEntries"] or int(data["observedBytes"]) > 67108864:
            raise ValueError("recovery inventory exceeds its bounded inspection")
    elif kind == "run":
        check_run(data)
    elif kind == "attemptControls":
        check_attempt_controls(data)
    elif kind == "runs":
        items = data["items"]
        if len(items) > data["page"]["limit"] or len({item["runId"] for item in items}) != len(items):
            raise ValueError("invalid attempt page bounds or duplicate identity")
        if any(item["jobId"] != data["jobId"] for item in items):
            raise ValueError("attempt belongs to a different job")
        for item in items:
            check_run(item)
    elif kind == "jobs":
        if len(data["items"]) > data["page"]["limit"]:
            raise ValueError("page exceeds its declared record limit")
        identities = [item["jobId"] for item in data["items"]]
        if len(identities) != len(set(identities)):
            raise ValueError("a job appears more than once in a page")
    elif kind == "queuePosition":
        if data["state"] == "queued" and (int(data["ahead"]) != int(data["position"]) - 1
                or int(data["position"]) > int(data["queuedTasks"]) or int(data["activeWorkers"]) > int(data["workerLimit"])):
            raise ValueError("queue position sample is inconsistent")
    elif kind == "logRange":
        if data["state"] == "available":
            window, lines, total = data["range"], data["lines"], int(data["totalLines"])
            first, count = int(window["firstLine"]), int(window["lineCount"])
            if count != len(lines) or [int(line["number"]) for line in lines] != list(range(first, first + count)):
                raise ValueError("log lines are not the declared contiguous range")
            if first > total + 1 or window["truncatedBefore"] != (first > 1) or window["truncatedAfter"] != (first + count - 1 < total):
                raise ValueError("log range markers disagree with its position")
            if int(data["redactedLines"]) > total or sum(line["redacted"] for line in lines) > int(data["redactedLines"]):
                raise ValueError("log redaction count is inconsistent")
            search = data["search"]
            if search is not None:
                matches = [int(value) for value in search["matches"]]
                if matches != sorted(set(matches)) or any(value > total for value in matches) or len(matches) > int(search["matchCount"]) \
                        or search["matchesTruncated"] != (int(search["matchCount"]) > len(matches)):
                    raise ValueError("log search matches are inconsistent")
    elif kind == "bootstrap":
        retention = data["runtime"].get("progressRetention")
        if retention is not None and (
                int(retention["expired"]) > int(retention["examined"])
                or ((int(retention["failures"]) == 0) != (retention["lastFailureCode"] is None))):
            raise ValueError("retention counters are inconsistent")
        scheduler = data["runtime"].get("scheduler")
        if scheduler is not None and scheduler["state"] == "available" and (
                int(scheduler["activeWorkers"]) > int(scheduler["workerLimit"])
                or int(scheduler["queuedTasks"]) > int(scheduler["queueCapacity"])):
            raise ValueError("scheduler sample exceeds configured capacity")
        limits = data["limits"]
        if limits["defaultPageLimit"] > limits["maxPageLimit"]:
            raise ValueError("default page size exceeds configured maximum")
        capabilities = [item["id"] for item in data["capabilities"]]
        if len(capabilities) != len(set(capabilities)):
            raise ValueError("duplicate capability identity")
        for item in data["capabilities"]:
            launch = item.get("launch")  # Optional: older v1 producers omit it.
            # An agent contract version is reported exactly for launch options that contact an agent.
            if launch is not None and launch["contactsAgent"] != (item["agentContractVersion"] is not None):
                raise ValueError("launch agent contact and agent contract version disagree")
    elif kind == "report":
        artifact = data["sourceArtifact"]
        if artifact is not None and artifact["binding"] != data["binding"]:
            raise ValueError("report and source artifact have different evidence bindings")
        summary = data["summary"]
        if summary is not None:
            if data["reportType"] == "exploration" and "confidence" not in summary:
                raise ValueError("exploration adapter has a foreign summary schema")
            if data["reportType"] == "revision-validation" and "result" not in summary:
                raise ValueError("validation adapter has a foreign summary schema")
        if data["acceptance"] == "accepted" and (summary is None or summary.get("result") != "passed"):
            raise ValueError("accepted report requires a passed validation summary")
        check_validation_cases(data)
        failure = data.get("validationFailure")
        if failure is not None:
            total, completed = int(failure["inputCount"]), int(failure["reportedCompletedPairs"])
            if completed > total or failure["reportedCleanupVerified"] != (failure["classification"] != "cleanup-unverified"):
                raise ValueError("failed operation count or reported cleanup contradicts its classification")
            expected = "resource-exhausted" if failure["reason"] == "timeout" else failure["reason"]
            if failure["classification"] != expected:
                raise ValueError("failed operation reason contradicts its classification")
            case_phase = failure["phase"] in ("before-case", "original-operation", "rebuilt-operation")
            if case_phase != (failure["inputOrdinal"] is not None):
                raise ValueError("failed operation position must identify an enclosing case phase")
            if failure["inputOrdinal"] is not None:
                ordinal = int(failure["inputOrdinal"])
                if not 1 <= ordinal <= total or completed + 1 != ordinal:
                    raise ValueError("failed operation position contradicts its reported completed prefix")
            if failure["phase"] in ("source-preparation", "build", "build-finalization", "capture-rebuilt") and completed != 0:
                raise ValueError("pre-comparison operation cannot claim completed pairs")
    elif kind == "snapshot":
        check_run(data["run"])
        if (data["throughCursor"] is None) != (data["throughSequence"] is None):
            raise ValueError("snapshot cursor and sequence must describe the same watermark")
        if "progress" in data:
            progress = data["progress"]
            count, next_sequence = int(progress["retainedEventCount"]), int(progress["nextSequence"])
            if count > 1024 or count + int(progress["queueDropped"]) + int(progress["historyDropped"]) > next_sequence:
                raise ValueError("snapshot progress counters exceed the boundary")
            if (count == 0) != (data["oldestCursor"] is None) or (next_sequence == 0) != (data["throughSequence"] is None):
                raise ValueError("snapshot retained records and cursors disagree")
            if data["throughSequence"] is not None and int(data["throughSequence"]) + 1 != next_sequence:
                raise ValueError("snapshot progress boundary disagrees with next sequence")
    elif kind == "events":
        seen = set()
        previous = -1
        binding = None
        for event in data["items"]:
            if event["type"] == "retention.gap":
                raise ValueError("transport gaps are not persisted poll-page entries")
            current_binding = (event["jobId"], event["runId"])
            if binding is not None and binding != current_binding:
                raise ValueError("poll page mixes attempts")
            binding = current_binding
            sequence = int(event["sequence"])
            if event["cursor"] in seen or sequence <= previous:
                raise ValueError("persisted poll page must be unique and ordered")
            seen.add(event["cursor"])
            previous = sequence
        if data["items"] and data["nextCursor"] != data["items"][-1]["cursor"]:
            raise ValueError("poll continuation must follow the last returned event")
    elif kind == "gitStatus":
        expected_head = {"attached": (True, True), "unborn": (True, False), "detached": (False, True)}[data["headState"]]
        if (data["headRefName"] is not None, data["headObjectId"] is not None) != expected_head:
            raise ValueError("Git status HEAD state disagrees with its branch and object")
        if len({entry["fileId"] for entry in data["entries"]}) != len(data["entries"]):
            raise ValueError("Git status file identities must be unique")
    elif kind == "gitDiff":
        if (data["scope"] == "commit") != (data["commitObjectId"] is not None):
            raise ValueError("only a commit diff names a commit")
        patch = data["patch"]
        if patch is not None and patch["fileId"] not in {item["fileId"] for item in data["files"]}:
            raise ValueError("a diff patch must belong to a listed file")
    elif kind == "gitWorkspace":
        length = {"sha1": 40, "sha256": 64}.get(data["objectFormat"])
        object_ids = [data["headObjectId"]]
        object_ids.extend(item["objectId"] for item in data["refs"])
        mapping = data["mapping"]
        if mapping is not None:
            object_ids.append(mapping["objectId"])
            if mapping["repositoryId"] != data["repositoryId"]:
                raise ValueError("Git provenance mapping belongs to another repository")
            if mapping["objectId"] != data["headObjectId"]:
                raise ValueError("workspace mapping must describe the observed HEAD")
            if mapping["acceptance"] == "accepted" and mapping["acceptanceArtifactId"] is None:
                raise ValueError("Git mapping cannot invent acceptance without evidence")
        if length is not None and any(len(oid) != length for oid in object_ids if oid is not None):
            raise ValueError("Git object ID is not full length for its repository format")
        state, head_ref = data["headState"], data["headRefId"]
        expected_head = {
            "attached": (True, True, True),
            "unborn": (True, False, False),
            "detached": (False, True, False),
        }[state]
        observed_head = (data["headRefName"] is not None, data["headObjectId"] is not None, head_ref is not None)
        if observed_head != expected_head:
            raise ValueError("Git HEAD state disagrees with its branch, object and ref fields")
        if head_ref is not None and not any(
            ref["refId"] == head_ref and ref["objectId"] == data["headObjectId"] and ref["displayName"] == data["headRefName"]
            for ref in data["refs"]
        ):
            raise ValueError("an attached HEAD must name a listed ref at the observed object")
        if len({ref["refId"] for ref in data["refs"]}) != len(data["refs"]):
            raise ValueError("Git refs must be unique")


def check_run_lifecycle_controls(validate) -> int:
    """Exercise every state/reason pair and start alternative in each Run position."""
    single = load_json(ROOT / "fixtures/run-completed-unaccepted.json")
    page = load_json(ROOT / "fixtures/runs-page.json")
    snapshot = load_json(ROOT / "fixtures/snapshot.json")
    expected = {
        "queued": {None}, "running": {None}, "cancelling": {None},
        "completed": {"COMPLETED", "NO_CHANGES"},
        "failed": {"FAILED", "REFUSED", "LIMIT_EXHAUSTED", "TIMED_OUT", "INFRASTRUCTURE_FAILED"},
        "cancelled": {"CANCELLED"}, "interrupted": {"PROCESS_INTERRUPTED"},
    }
    all_reasons = [None, "COMPLETED", "NO_CHANGES", "REFUSED", "CANCELLED", "LIMIT_EXHAUSTED",
                   "TIMED_OUT", "FAILED", "INFRASTRUCTURE_FAILED", "PROCESS_INTERRUPTED"]
    checked = 0

    def check(run, valid):
        nonlocal checked
        documents = [
            {**single, "data": run},
            {**page, "data": {**page["data"], "items": [run]}},
            {**snapshot, "data": {**snapshot["data"], "run": run}},
        ]
        for document in documents:
            try:
                validate(document)
                check_semantics(document)
            except (fastjsonschema.JsonSchemaException, ValueError) as error:
                if valid:
                    raise ValueError("valid lifecycle metadata was rejected") from error
            else:
                if not valid:
                    raise ValueError("contradictory lifecycle metadata was accepted")
            checked += 1

    for state, valid_reasons in expected.items():
        run = {**single["data"], "state": state, "resultRevisionId": None, "usage": None,
               "startedAt": None if state == "queued" else single["data"]["startedAt"],
               "endedAt": single["data"]["endedAt"] if state in ("completed", "failed", "cancelled", "interrupted") else None}
        for reason in all_reasons:
            check({**run, "terminalReason": reason}, reason in valid_reasons)
        for started in (None, single["data"]["startedAt"]):
            valid = (started is None) if state == "queued" else (started is not None) if state in ("running", "completed") else True
            check({**run, "terminalReason": next(reason for reason in all_reasons if reason in valid_reasons), "startedAt": started}, valid)
    return checked


def check_validation_display_controls(validate) -> int:
    """Authored wire controls only: byte/text binding and absence of partial results."""
    original = load_json(ROOT / "fixtures/report-normal-cases.json")
    cases = [
        ([65], None, "A", 1), ([0xef, 0xbb, 0xbf, 65], None, "\\ufeffA", 4),
        ([92, 13, 10, 9, 0, 0xe2, 0x80, 0xae], None, '\\\\\\r\\n\n\\t\\u0000\\u202e', 8),
        ([0xff], None, None, None), ([0xc3, 0x28], None, None, None), ([0xe2], None, None, None),
        ([65] * 127 + [0xe2], "130", "A" * 127, 127),
    ]
    checked = 0
    def check(document, valid):
        nonlocal checked
        try:
            validate(document)
            check_semantics(document)
        except (fastjsonschema.JsonSchemaException, ValueError) as error:
            if valid:
                raise ValueError("valid validation display metadata was rejected") from error
        else:
            if not valid:
                raise ValueError("fabricated validation display metadata was accepted")
        checked += 1
    for octets, total, text, consumed in cases:
        document = copy.deepcopy(original)
        item = document["data"]["validationCases"]["items"][0]
        count = total or str(len(octets))
        hexadecimal = "".join(("" if i == 0 else "\n" if i % 16 == 0 else " ") + format(byte, "02x")
                              for i, byte in enumerate(octets))
        preview = {"totalBytes": count, "prefixBytes": len(octets), "hex": hexadecimal,
                   "text": text, "textBytes": consumed, "truncated": int(count) > len(octets)}
        item.update(originalStdoutBytes=count, rebuiltStdoutBytes=count,
                    originalStdoutPreview=preview, rebuiltStdoutPreview=preview)
        check(document, True)
        item["originalStdoutPreview"] = item["rebuiltStdoutPreview"] = {
            **preview, "text": "fabricated", "textBytes": len(octets)}
        check(document, False)
        if text is not None:
            item["originalStdoutPreview"] = item["rebuiltStdoutPreview"] = {**preview, "text": None, "textBytes": None}
            check(document, False)
    document = copy.deepcopy(original)
    document["data"].update(state="partial", validationCases=None, validationFailure=None)
    check(document, False)
    document["data"]["summary"] = None
    check(document, True)
    return checked


def check_validation_mismatch_controls(validate) -> int:
    """Authored multi-page receipt metadata; no execution, HTTP or browser instance."""
    original = load_json(ROOT / "fixtures/report-normal-cases.json")
    checked = 0
    def check(document, valid):
        nonlocal checked
        try:
            validate(document)
            check_semantics(document)
        except (fastjsonschema.JsonSchemaException, ValueError) as error:
            if valid:
                raise ValueError("valid mismatch page metadata was rejected") from error
        else:
            if not valid:
                raise ValueError("contradictory mismatch page metadata was accepted")
        checked += 1
    def page(number):
        document = copy.deepcopy(original)
        detail = document["data"]["validationCases"]
        document["data"]["summary"].update(result="failed", casesCompared="61")
        template = detail["items"][0]
        items = []
        for ordinal in range((number - 1) * 20 + 1, min(number * 20, 61) + 1):
            item = copy.deepcopy(template)
            item.update(caseId=f"case_{ordinal}", ordinal=str(ordinal))
            if ordinal in (22, 61):
                item.update(outcome="mismatch", stdoutMatches=False)
                item["rebuiltStdoutPreview"]["hex"] = "00 fe 0a"
            items.append(item)
        detail.update(page=number, totalPages=4, totalInputs="61", matchedInputs="59", items=items,
                      previousPage=number - 1 if number > 1 else None,
                      nextPage=number + 1 if number < 4 else None,
                      firstMismatchPage=2, previousMismatchPage=2 if number > 2 else None,
                      nextMismatchPage=2 if number < 2 else 4 if number < 4 else None)
        return document
    for number in range(1, 5):
        check(page(number), True)
        indexed = page(number)
        indexed["data"]["validationCases"]["comparisonIndex"] = {
            "referenceObservationsSha256": "c" * 64, "mismatchBitmapHex": "0000200000000010"}
        check(indexed, True)
    for bitmap in ("", "0", "GG", "000020000000001000", "0000000000000030",
                   "0000000000000000", "0100000000000010"):
        document = page(1)
        document["data"]["validationCases"]["comparisonIndex"] = {
            "referenceObservationsSha256": "c" * 64, "mismatchBitmapHex": bitmap}
        check(document, False)
    document = page(2)
    document["data"]["validationCases"].update(nextMismatchPage=3, comparisonIndex={
        "referenceObservationsSha256": "c" * 64, "mismatchBitmapHex": "0000200000000010"})
    check(document, False)
    for fields in ({"firstMismatchPage": None}, {"firstMismatchPage": 1}, {"firstMismatchPage": 5},
                   {"previousMismatchPage": 1}, {"nextMismatchPage": 1}, {"nextMismatchPage": 3},
                   {"nextMismatchPage": None}, {"previousMismatchPage": 0}, {"nextMismatchPage": 2.5}):
        document = page(1)
        document["data"]["validationCases"].update(fields)
        check(document, False)
    document = page(1)
    del document["data"]["validationCases"]["firstMismatchPage"]
    check(document, False)
    for field in ("previousMismatchPage", "nextMismatchPage"):
        del document["data"]["validationCases"][field]
    check(document, True)
    document = page(3)
    document["data"]["validationCases"].update(matchedInputs="60", firstMismatchPage=1,
                                                previousMismatchPage=2, nextMismatchPage=4)
    check(document, False)
    document = copy.deepcopy(original)
    document["data"]["validationCases"].update(firstMismatchPage=None, previousMismatchPage=None, nextMismatchPage=None)
    check(document, True)
    document["data"]["validationCases"]["firstMismatchPage"] = 1
    check(document, False)
    return checked


# Collection/detail documents the route matrix reserves until their owning issues add exact schemas.
RESERVED_ROUTE_DOCUMENTS = {"artifacts", "file", "files", "matches", "revisions"}


def check_route_matrix_documents(schema: dict) -> int:
    """Every success document named by the documented HTTP route matrix is a schema kind or reserved."""
    kinds = {branch["properties"]["kind"]["const"] for branch in schema["oneOf"]
             if "kind" in branch.get("properties", {})}
    lines = (ROOT.parents[2] / "docs" / "web-api.md").read_text().splitlines()
    start = lines.index("## HTTP route matrix")
    header = next(index for index in range(start, len(lines)) if lines[index].startswith("| Method and route"))
    rows = []
    for line in lines[header + 2:]:
        if not line.startswith("|"):
            break
        rows.append(line)
    named = {match.group(1) for row in rows
             for match in re.finditer(r"`[0-9]{3} ([A-Za-z]+)`", row.split(" | ")[1])}
    if len(rows) < 30 or not named:
        raise ValueError("docs/web-api.md HTTP route matrix was not found or parsed")
    unknown = named - kinds - RESERVED_ROUTE_DOCUMENTS
    if unknown:
        raise ValueError(f"route matrix documents lack a schema kind or reservation: {sorted(unknown)}")
    return len(rows)


def main() -> int:
    try:
        manifest = load_json(ROOT / "fixtures.json")
        schema = load_json(ROOT / manifest["schema"])
    except (KeyError, TypeError, ValueError) as error:
        print(f"Could not load contract manifest or schema: {error}", file=sys.stderr)
        return 2
    validate: Callable[[dict], Any] = cast(Callable[[dict], Any], fastjsonschema.compile(schema))
    records = manifest["fixtures"]
    declared = [record["file"] for record in records]
    actual = {str(path.relative_to(ROOT)) for path in (ROOT / "fixtures").glob("*.json")}
    if len(declared) != len(set(declared)) or set(declared) != actual:
        raise ValueError("fixture manifest must cover each fixture exactly once")

    failures = []
    accepted = rejected = 0
    for record in records:
        try:
            filename = record["file"]
            value = load_json(ROOT / filename)
        except (KeyError, TypeError, ValueError) as error:
            failures.append(f"invalid fixture record: {error}")
            continue
        try:
            validate(value)
            check_semantics(value)
        except (fastjsonschema.JsonSchemaException, ValueError) as error:
            if record["valid"]:
                failures.append(f"{record['file']}: unexpected rejection: {error}")
            else:
                rejected += 1
        else:
            if record["valid"]:
                accepted += 1
            else:
                failures.append(f"{record['file']}: invalid fixture was accepted")
    lifecycle_controls = 0
    validation_display_controls = 0
    mismatch_controls = 0
    try:
        check_outcomes(manifest, validate)
    except (fastjsonschema.JsonSchemaException, KeyError, TypeError, ValueError) as error:
        failures.append(f"outcomes.json: {error}")
    try:
        lifecycle_controls = check_run_lifecycle_controls(validate)
    except (fastjsonschema.JsonSchemaException, KeyError, TypeError, ValueError) as error:
        failures.append(f"run lifecycle controls: {error}")
    try:
        validation_display_controls = check_validation_display_controls(validate)
    except (fastjsonschema.JsonSchemaException, KeyError, TypeError, ValueError) as error:
        failures.append(f"validation display controls: {error}")
    try:
        mismatch_controls = check_validation_mismatch_controls(validate)
    except (fastjsonschema.JsonSchemaException, KeyError, TypeError, ValueError) as error:
        failures.append(f"validation mismatch controls: {error}")
    try:
        route_rows = check_route_matrix_documents(schema)
    except (KeyError, StopIteration, ValueError) as error:
        failures.append(f"docs/web-api.md route matrix: {error}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"v1 design contracts: {accepted} valid fixtures accepted; {rejected} invalid fixtures rejected; {len(OUTCOME_EXPECTATIONS)} web outcomes verified")
    print(f"run lifecycle metadata: {lifecycle_controls} envelope controls verified")
    print(f"validation display metadata: {validation_display_controls} authored envelope controls verified")
    print(f"validation mismatch navigation: {mismatch_controls} authored envelope controls verified")
    print(f"route matrix documents: {route_rows} documented rows name schema kinds or reservations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
