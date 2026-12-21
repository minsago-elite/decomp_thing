"""Conserve native records and associate only unique, checked same-kind endpoints."""

from collections import Counter, defaultdict
from dataclasses import dataclass

from .canonical import canonical, commitment, off, require, rid

COORDINATES = ("instruction", "return")
CALLS = {"ordinary-direct-call", "other-call", "indirect-call"}


def span(axis, file, index, start, end):
    require((start is None and end is None) or 0 <= start < end, "invalid span")
    return {
        "axis": axis, "file": file, "section": index if axis != "linked-load" else None,
        "segment": index if axis == "linked-load" else None,
        "start": None if start is None else off(start), "end": None if end is None else off(end),
    }


def range_key(row):
    def number(value):
        return -1 if value is None else int(value, 16)
    return (row["axis"], row["file"], -1 if row["section"] is None else row["section"],
            -1 if row["segment"] is None else row["segment"], number(row["start"]), number(row["end"]))


def union(intervals):
    merged = []
    for start, end in sorted(intervals):
        require(start < end, "empty interval")
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def complement(start, end, intervals):
    cursor = start
    for lower, upper in union(intervals):
        require(start <= lower < upper <= end, "span exceeds container")
        if lower > cursor:
            yield cursor, lower
        cursor = upper
    if cursor < end:
        yield cursor, end


def coalesce(ranges):
    bounded = defaultdict(list)
    unknown = {}
    for row in ranges:
        key = range_key(row)[:4]
        if row["start"] is None:
            unknown[key] = row
        else:
            bounded[key].append((int(row["start"], 16), int(row["end"], 16)))
    result = list(unknown.values())
    for (axis, file, section, segment), intervals in bounded.items():
        result.extend(span(axis, file, max(section, segment), start, end)
                      for start, end in union(intervals))
    return sorted(result, key=range_key)


def gap_rows(role, ranges):
    reasons = defaultdict(list)
    for row, reason in ranges:
        reasons[reason].append(row)
    return sorted((
        {"id": "gap-" + commitment(["gap-v1", role, row, reason]), "range": row,
         "reason": reason, "count": None}
        for reason, containers in reasons.items() for row in coalesce(containers)
    ), key=lambda row: (range_key(row["range"]), row["reason"]))


def _range_events(rows):
    """Encode each union as transitions between zero and nonzero occupancy."""
    events = defaultdict(Counter)
    unknown = set()
    for row, reason in rows:
        key = (row["axis"], row["file"], row["section"], row["segment"], reason)
        if row["start"] is None:
            require(row["end"] is None, "invalid unknown range")
            unknown.add(key)
            continue
        start, end = int(row["start"], 16), int(row["end"], 16)
        require(start < end, "invalid range")
        events[key][start] += 1
        events[key][end] -= 1

    transitions = {}
    for key, endpoints in events.items():
        count = 0
        changes = []
        for position, delta in sorted(endpoints.items()):
            occupied = count != 0
            count += delta
            if occupied != (count != 0):
                changes.append(position)
        transitions[key] = changes
    return unknown, transitions


def _check_ranges(raw, encoded):
    require(len({(canonical(row), reason) for row, reason in encoded}) == len(encoded)
            and _range_events(raw) == _range_events(encoded), "census range conservation")


def census(subject, role, reader, producer, policy, inputs, records, coverage=(), gaps=(), errors=()):
    check_records(records)
    errors = sorted(errors, key=canonical)
    require(len({canonical(row) for row in errors}) == len(errors), "duplicate error")
    coverage, gaps = list(coverage), list(gaps)
    encoded_coverage, encoded_gaps = coalesce(coverage), gap_rows(role, gaps)
    _check_ranges([(row, None) for row in coverage], [(row, None) for row in encoded_coverage])
    _check_ranges(gaps, [(row["range"], row["reason"]) for row in encoded_gaps])
    return {
        "schemaVersion": 1, "provider": "call-pair-same-link-census-v1",
        "subject": subject, "role": role, "readerSha256": reader, "producerSha256": producer,
        "policySha256": policy, "inputs": sorted(set(inputs)), "status": "failed" if errors else "complete",
        "count": None if errors else len(records), "records": sorted(records, key=lambda r: canonical(r["locator"])),
        "coverage": encoded_coverage, "gaps": encoded_gaps, "errors": errors,
    }


def check_records(records):
    ids = set()
    for row in records:
        record = row["id"]
        require(record == rid(row["locator"]), "identity-mismatch")
        require(record not in ids, "duplicate-record")
        ids.add(record)


@dataclass(frozen=True)
class Facts:
    """Checked evidence not serialized as a native observation."""

    owner: tuple | None = None
    symbol: dict | None = None
    target: int | None = None
    named: bool = False
    extent: tuple | None = None
    evidence: tuple = ()


def coordinate(row, role, kind):
    value = row[kind]
    if value is None:
        return None
    if role == "dwarf":
        return int(value["decoded"], 16) if value["decodedKind"] == "address" else None
    return int(value["offset"], 16) if value["space"] == "elf-va" else None


def may_own(typed, machine):
    return typed.owner is None or machine.owner is None or typed.owner == machine.owner


def candidate_links(typed, machine, facts):
    by_coordinate = defaultdict(list)
    for row in machine:
        for kind in COORDINATES:
            address = coordinate(row, "machine", kind)
            if address is not None:
                by_coordinate[kind, address].append(row)
    links = defaultdict(set)
    for row in typed:
        for kind in COORDINATES:
            address = coordinate(row, "dwarf", kind)
            for other in by_coordinate.get((kind, address), ()):
                if may_own(facts[row["id"]], facts[other["id"]]):
                    links[row["id"], other["id"]].add(kind)
    return links


def _coordinates(row, role):
    return tuple(coordinate(row, role, kind) for kind in COORDINATES)


def _edge_reasons(left, right, facts, shared, indexed, links, complete):
    typed, machine = facts[left["id"]], facts[right["id"]]
    reasons = set(left["reasonCodes"]) | set(right["reasonCodes"])
    for endpoint in (left["id"], right["id"]):
        if len(indexed[endpoint]) > 1:
            reasons.update("ambiguous-" + kind for link in indexed[endpoint] for kind in links[link])
    for kind in COORDINATES:
        address = coordinate(right, "machine", kind)
        if address is not None and machine.owner is not None and shared[machine.owner, kind, address] > 1:
            reasons.add("ambiguous-" + kind)
    if not complete:
        reasons.add("dependency-unavailable")
    if reasons - {"dependency-unavailable"}:
        return reasons
    if machine.owner is None or machine.symbol is None or typed.owner != machine.owner:
        reasons.add("wrong-parent")
        return reasons
    pair = _coordinates(right, "machine")
    if any(a is not None and a != b for a, b in zip(_coordinates(left, "dwarf"), pair, strict=True)):
        reasons.add("coordinate-conflict")
    if typed.target is not None and machine.target is not None and typed.target != machine.target:
        reasons.add("target-mismatch")
    require(None not in (*pair, machine.target) or reasons, "incomplete checked edge")
    return reasons


def _conflicts(proposals):
    by_left, by_right = defaultdict(list), defaultdict(list)
    for owner, instruction, following, refs in proposals:
        by_left[owner, instruction].append((following, refs))
        by_right[owner, following].append((instruction, refs))
    return {ref for index in (by_left, by_right) for bucket in index.values()
            if len({value for value, _ in bucket}) > 1
            for _, refs in bucket for ref in refs}


def _singleton_reason(role, row, facts, complete, typed, covered):
    if role == "machine" and row["kind"] not in CALLS:
        return None
    if not complete:
        return "dependency-unavailable"
    checked = facts[row["id"]]
    addresses = _coordinates(row, role)
    if not checked.named or all(address is None for address in addresses):
        return None
    if role == "dwarf":
        if row["reasonCodes"]:
            return None
        return "missing-machine-record" if covered(row, checked) else "coverage-gap"
    for other in typed:
        if not may_own(facts[other["id"]], checked):
            continue
        for kind, address in zip(COORDINATES, addresses, strict=True):
            attribute = other[kind]
            if address is not None and attribute is not None and attribute["decodedKind"] != "address":
                return "coverage-gap"
    return "missing-typed-record"


def reconcile(subject, typed_census, machine_census, facts, *, base=0, covered=lambda _r, _f: False):
    typed = typed_census["records"] if typed_census is not None else []
    machine = machine_census["records"] if machine_census is not None else []
    check_records([*typed, *machine])
    complete = all(doc is not None and doc["status"] == "complete"
                   for doc in (typed_census, machine_census))
    by_id = {row["id"]: row for row in (*typed, *machine)}
    links = candidate_links(typed, machine, facts)
    indexed = defaultdict(list)
    for key in links:
        for ref in key:
            indexed[ref].append(key)

    shared = Counter((facts[row["id"]].owner, kind, address)
                     for row in machine for kind in COORDINATES
                     if (address := coordinate(row, "machine", kind)) is not None)
    proposals = []
    for row in typed:
        ref = row["id"]
        instruction, following = _coordinates(row, "dwarf")
        if facts[ref].owner is not None and None not in (instruction, following) and min(instruction, following) >= base:
            proposals.append((facts[ref].owner, instruction, following, (ref,)))

    reasons_by_edge = {}
    for key in sorted(links):
        left, right = key
        reasons = _edge_reasons(by_id[left], by_id[right], facts, shared, indexed, links, complete)
        reasons_by_edge[key] = reasons
        if not reasons:
            proposals.append((facts[right].owner, *_coordinates(by_id[right], "machine"), key))

    conflicts = _conflicts(proposals)
    edges, groups, dispositions = [], [], []
    grouped = set()

    def group(kind, members, reasons):
        members = sorted(members)
        group_id = "site-" + commitment(["group-v1", subject, members])
        codes = sorted(reasons)
        groups.append({"id": group_id, "kind": kind, "members": members, "reasons": codes})
        for ordinal, raw in enumerate(members):
            require(tuple(raw) not in grouped, "duplicate-record")
            grouped.add(tuple(raw))
            disposition = ("normalized", "deduplicated")[ordinal] if kind == "supported" else kind
            dispositions.append({"raw": raw, "group": group_id, "kind": disposition, "reasons": codes})

    for (left, right), reasons in reasons_by_edge.items():
        conflict = left in conflicts or right in conflicts
        if conflict:
            reasons.add("coordinate-conflict")
        supported = not reasons
        instruction, following = _coordinates(by_id[right], "machine")
        edge = {
            "dwarf": left, "machine": right, "owner": facts[right].symbol if supported else None,
            "instructionRva": off(instruction - base) if supported else None,
            "returnRva": off(following - base) if supported else None,
            "targetRva": off(facts[right].target - base) if supported else None,
            "status": "conflict" if conflict else "supported" if supported else "unproved",
            "reasons": sorted(reasons), "evidence": sorted(set(facts[left].evidence) | set(facts[right].evidence)),
        }
        edges.append(edge)
        if supported:
            group("supported", [["dwarf", left], ["machine", right]], ())

    for role, rows in (("dwarf", typed), ("machine", machine)):
        for row in rows:
            ref = row["id"]
            if (role, ref) in grouped:
                continue
            reasons = set(row["reasonCodes"])
            if ref in conflicts:
                reasons.add("coordinate-conflict")
            for edge in indexed[ref]:
                reasons.update(reasons_by_edge[edge])
            if not indexed[ref]:
                extra = _singleton_reason(role, row, facts, complete, typed, covered)
                if extra:
                    reasons.add(extra)
            kind = ("census-only" if role == "machine" and
                    row["kind"] not in CALLS | {"possible-transfer"} else "unresolved")
            group(kind, [[role, ref]], reasons)
    require(len(grouped) == len(by_id), "undisposed-record")
    return edges, sorted(groups, key=lambda row: row["id"]), sorted(dispositions, key=lambda row: row["raw"])
