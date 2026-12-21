"""Reconstruct covered machine transfers without DWARF or recovery input."""

from collections import defaultdict
from dataclasses import dataclass
import re

from .canonical import off, require, rid
from .decoder import classify, decode, immediate
from .elf import intersect_relocations, relocation_key
from .reconcile import CALLS, Facts, complement, span, union

OBJECTS = ("caller.o", "callees.o")
_MAP_START = b"Linker script and memory map"
_MAP_OUTPUT = re.compile(rb"^(\.[^\s]+)\s+0x[0-9a-f]+(?:\s+0x[0-9a-f]+)?\s*$")
_MAP_INPUT = re.compile(rb"^\s+(\.[^\s]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s*$")
_LISTED = re.compile(rb"^\s*(\d+)\s+([0-9a-f]+)\s+([0-9A-F]+) \s*\t(.*)$")
_CONTINUATION = re.compile(rb"^\s*(\d+)\s+([0-9A-F]+)\s*$")
_CALL = re.compile(rb"callq?\s+([A-Za-z_.$][\w.$]*)(?:@PLT)?")
_ASSEMBLY_SECTION = re.compile(rb'^\.section\s+"?([^"\s,]+)')


@dataclass(frozen=True)
class Contribution:
    line: int
    name: str
    source: int
    output: int
    start: int
    size: int

    @property
    def locator(self):
        return [self.output, off(self.start), off(self.size), self.line]


def contributions(images, map_bytes):
    rich = images["rich"]
    output = None
    found = []
    started = False
    for number, raw in enumerate(map_bytes.splitlines(), 1):
        if raw == _MAP_START:
            require(not started, "repeated link map")
            started = True
        if not started:
            continue
        if match := _MAP_OUTPUT.fullmatch(raw):
            output = rich.named(match[1])
        if match := _MAP_INPUT.fullmatch(raw):
            name = match[4].decode("ascii")
            if name not in OBJECTS:
                continue
            section = images[name].named(match[1])
            if section is not None and section.executable:
                require(output is not None and output.executable, "placement-mismatch")
                found.append(Contribution(number, name, section.index, output.index,
                                          int(match[2], 16), int(match[3], 16)))
    require(started, "missing link map")
    return found


def bounds_metadata(images):
    sections = {name: [[s.index, s.name.decode("ascii"), s.offset, s.address, s.size]
                       for s in elf.sections if s.executable]
                for name, elf in sorted(images.items())}
    loads = [[p.index, p.offset, p.address, p.size, p.memory]
             for p in images["rich"].loads if p.flags & 1]
    return sections, loads


def _asm_sections(raw):
    section = b".text"
    rows = {}
    for number, line in enumerate(raw.splitlines(), 1):
        body = line.split(b"#", 1)[0].strip()
        if body in (b".text", b".data", b".bss"):
            section = body
        elif match := _ASSEMBLY_SECTION.match(body):
            section = match[1]
        else:
            require(not re.match(rb"^\.(pushsection|popsection|subsection|previous)\b", body),
                    "unsupported assembly section switch")
        rows[number] = (section, line.strip(), body)
    return rows


def listing_rows(elf, listing, assembly):
    """Return executable listing spans only, with native source and listing lines."""
    source = _asm_sections(assembly)
    executable = {s.name: s for s in elf.sections if s.executable}
    pending = None
    rows = defaultdict(list)
    for number, line in enumerate(listing.splitlines(), 1):
        if match := _LISTED.fullmatch(line):
            ordinal = int(match[1])
            pending = None
            name, exact, body = source.get(ordinal, (None, None, None))
            if name in executable and body and not body.startswith(b"."):
                require(match[4].strip() == exact, "listing-mismatch")
                target = _CALL.fullmatch(body)
                pending = [int(match[2], 16), bytes.fromhex(match[3].decode("ascii")),
                           number, ordinal, target[1] if target else None]
                rows[executable[name].index].append(pending)
            elif name in executable and body and re.match(rb"^\.(?:p2align|align|balign|byte|word|long|quad)\b", body):
                require(match[4].strip() == exact, "listing-mismatch")
                pending = [int(match[2], 16), bytes.fromhex(match[3].decode("ascii")), number, ordinal, None]
                rows[executable[name].index].append(pending)
        elif pending is not None and (match := _CONTINUATION.fullmatch(line)) and int(match[1]) == pending[3]:
            pending[1] += bytes.fromhex(match[2].decode("ascii"))
        else:
            pending = None
    for index, listed in rows.items():
        section = elf.sections[index]
        prior = 0
        for start, data, *_ in sorted(listed):
            require(prior <= start < start + len(data) <= section.size
                    and elf.read(section.offset + start, len(data)) == data, "listing-mismatch")
            prior = start + len(data)
    return rows


def _located(space, value):
    return None if value is None else {"space": space, "offset": off(value)}


def _owners(symbols, section, start, end):
    return [s for s in symbols if s.kind == 2 and s.section == section and
            (s.address < end and start < s.address + s.size if s.size else start <= s.address < end)]


def _whole(symbols, start, end):
    if len(symbols) == 1:
        only = symbols[0]
        if only.address <= start < end <= only.address + only.size:
            return only
    return None


def _global(symbol):
    return symbol is not None and symbol.binding == 1 and symbol.visibility == 0 and symbol.size > 0


def _same_owner(left, right, placement):
    return (_global(left) and _global(right)
            and left.name == right.name and left.size == right.size
            and left.address + placement.start == right.address)


def _exact_place(elf, obj, section, options):
    if len(options) != 1:
        return None
    place = options[0]
    linked = elf.sections[place.output]
    if (place.size != section.size or place.start < linked.address
            or place.start + place.size > linked.address + linked.size
            or obj.sections[place.source] != section):
        return None
    return place


def _target_symbol(images, symbols, raw_name, address):
    candidates = [symbol for symbol in symbols["rich"] if symbol.kind == 2
                  and symbol.address == address and symbol.section > 0]
    return candidates, (candidates[0] if len(candidates) == 1 and _global(candidates[0])
                        and candidates[0].name == raw_name
                        and candidates[0].section < len(images["rich"].sections) else None)


def _record(images, symbols, object_reloc, final_reloc, unbounded, cell,
            object_row, linked_row, object_next, linked_next, place, placements, named, evidence):
    name, source, line = cell
    obj, rich, stripped = images[name], images["rich"], images["stripped"]
    kind = classify(object_row.raw, object_row.text)
    if kind is None:
        return None, None
    locator = ["object", obj.file, source.index, off(object_row.address),
               place.locator if linked_row is not None else None]
    reasons = set()
    vo = _owners(symbols[name], source.index, object_row.address, object_row.end)
    oo = _whole(vo, object_row.address, object_row.end)
    linked_section = rich.sections[place.output] if place is not None else None
    vl = _owners(symbols["rich"], linked_section.index, linked_row.address, linked_row.end) if linked_row else []
    lo = _whole(vl, linked_row.address, linked_row.end) if linked_row else None
    linked_valid = linked_row is not None and _same_owner(oo, lo, place)
    if len(vo) > 1 or len(vl) > 1:
        reasons.add("ambiguous-owner")
    elif not linked_valid:
        reasons.add("unowned")
    elif lo.name != named:
        reasons.add("outside-named-caller")
    if place is None:
        reasons.add("unplaced-range")
    elif linked_row is None:
        reasons.add("placement-mismatch")
    if kind in {"other-call", "possible-transfer"}:
        reasons.add("unsupported-encoding")
    if kind in {"indirect-call", "indirect-jump"}:
        reasons.add("indirect-transfer")
    if kind not in CALLS | {"possible-transfer"}:
        reasons.add("unsupported-transfer")
    obj_rels = intersect_relocations(object_reloc, object_row.address, object_row.end)
    final_rels = intersect_relocations(final_reloc, linked_row.address, linked_row.end) if linked_row else []
    unknown = [row for row in unbounded if row["file"] == obj.file and row["targetSection"] == source.index
               or linked_row is not None and row["file"] in (rich.file, stripped.file)]
    target = immediate(linked_row) if linked_row else None
    candidates, exact = _target_symbol(images, symbols, line[4] if line else None, target)
    if kind == "ordinary-direct-call":
        if line is None or line[4] is None or line[1] != object_row.raw:
            reasons.add("listing-mismatch")
        if linked_next is None or object_next is None or linked_row and linked_next != linked_row.end:
            reasons.add("missing-successor")
        if len(candidates) > 1:
            reasons.add("ambiguous-target")
        rel = obj_rels[0] if len(obj_rels) == 1 else None
        if rel is not None:
            undefined = [s for s in symbols[name] if s.table == rel["symbolTable"]
                         and s.index == rel["symbolIndex"]]
        else:
            undefined = []
        if (rel is None or rel["encoding"] != "RELA" or rel["kind"] not in (2, 4)
                or int(rel["offset"], 16) != object_row.address + 1 or rel["addend"] != -4
                or object_row.raw != b"\xe8\0\0\0\0" or len(undefined) != 1 or line is None
                or (undefined[0].section, undefined[0].binding, undefined[0].visibility, undefined[0].name)
                != (0, 1, 0, line[4])):
            reasons.add("object-relocation")
        if any(row["writeBytes"] is not None for row in final_rels):
            reasons.add("dynamic-write")
        if unknown or any(row["writeBytes"] is None for row in obj_rels + final_rels):
            reasons.add("unknown-relocation")
        if linked_valid and lo.name == named and exact is not None:
            definitions = []
            for peer in OBJECTS:
                if peer == name:
                    continue
                for symbol in symbols[peer]:
                    if not _global(symbol) or symbol.kind != 2 or symbol.section <= 0 or symbol.name != exact.name:
                        continue
                    section = images[peer].sections[symbol.section]
                    candidate = _exact_place(rich, images[peer], section,
                        [p for p in placements if p.name == peer and p.source == symbol.section])
                    if (candidate is not None and section.executable and symbol.address + symbol.size <= section.size
                            and candidate.output == exact.section and _same_owner(symbol, exact, candidate)
                            and rich.mapped(exact.address, exact.size, executable=True) ==
                            rich.sections[exact.section].offset + exact.address - rich.sections[exact.section].address):
                        definitions.append(symbol)
            if len(definitions) != 1:
                reasons.add("placement-mismatch")
        if linked_row is not None:
            offset = stripped.mapped(linked_row.address, len(linked_row.raw), executable=True)
            delta = target - linked_row.end if target is not None else None
            if (stripped.read(offset, len(linked_row.raw)) != linked_row.raw or exact is None
                    or delta is None or not -(1 << 31) <= delta < 1 << 31
                    or linked_row.raw != b"\xe8" + delta.to_bytes(4, "little", signed=True)
                    or object_next is None or object_next + place.start != linked_next):
                reasons.add("unstable-bytes")
    result = {
        "id": rid(locator), "locator": locator, "kind": kind, "objectBytes": object_row.raw.hex(),
        "linkedBytes": linked_row.raw.hex() if linked_row else None,
        "listingLine": line[2] if line else None, "assemblyLine": line[3] if line else None,
        "instruction": _located("elf-va", linked_row.address) if linked_row else
        _located("elf-section", object_row.address),
        "return": (_located("elf-va", linked_next) if linked_row else
                   _located("elf-section", object_next)) if kind in CALLS else None,
        "target": _located("elf-va", target),
        "objectReturn": off(object_next) if kind in CALLS and object_next is not None else None,
        "objectOwners": [s.extent(obj.file) for s in vo], "linkedOwners": [s.extent(rich.file) for s in vl],
        "targetSymbols": [s.extent(rich.file) for s in candidates],
        "relocations": sorted(obj_rels + final_rels, key=relocation_key),
        "unboundedRelocations": sorted(unknown, key=relocation_key), "reasonCodes": sorted(reasons),
    }
    key = (lo.table, lo.index) if linked_valid else None
    return result, Facts(key, lo.reference(rich.file) if key else None, target,
                         bool(key and lo.name == named), (lo.address, lo.address + lo.size) if key else None,
                         tuple(evidence))


@dataclass
class Inspection:
    rows: list
    facts: dict
    coverage: list
    gaps: list
    errors: list
    boundaries: dict
    placements: list


def inspect(images, placements, listings, engine, tool, scratch, named, evidence):
    """Read only projected ELF views and exact executable listing and contribution spans."""
    rich, stripped = images["rich"], images["stripped"]
    result = Inspection([], {}, [], [], [], {}, placements)
    symbols = {name: list(elf.symbols()) for name, elf in images.items() if name != "stripped"}
    final_rows, final_unknown = [], []
    for elf in (rich, stripped):
        rows, unknown = elf.relocations()
        final_rows.extend(rows)
        final_unknown.extend(unknown)
    linked_coverage = defaultdict(list)
    for name in OBJECTS:
        obj = images[name]
        listed = listings[name]
        sections = [section for section in obj.sections if section.executable]
        object_rows, object_unknown = obj.relocations({section.index for section in sections})
        for section in sections:
            if section.size == 0:
                continue
            rows = listed[section.index]
            intervals = [(row[0], row[0] + len(row[1])) for row in rows]
            for a, b in complement(0, section.size, intervals):
                result.gaps.append((span("object-section", obj.file, section.index, a, b), "unlisted-range"))
            place = _exact_place(rich, obj, section, [p for p in placements if p.name == name and
                                                      p.source == section.index])
            if place is None:
                result.gaps.append((span("object-section", obj.file, section.index, 0, section.size),
                                    "unplaced-range"))
            for lower, upper in union(intervals):
                interval = span("object-section", obj.file, section.index, lower, upper)
                try:
                    object_code = obj.read(section.offset + lower, upper - lower)
                    local = decode(tool, engine, lower, object_code, scratch)
                    result.coverage.append(interval)
                    final = {}
                    if place is not None:
                        linked_section = rich.sections[place.output]
                        start = place.start + lower
                        offset = linked_section.offset + start - linked_section.address
                        require(rich.mapped(start, upper - lower, executable=True) == offset, "mapping-mismatch")
                        final_code = rich.read(offset, upper - lower)
                        final = {row.address: row for row in decode(tool, engine, start, final_code, scratch)}
                        require([(r.address + place.start, len(r.raw), classify(r.raw, r.text)) for r in local]
                                == [(r.address, len(r.raw), classify(r.raw, r.text)) for r in final.values()],
                                "placement-mismatch")
                        lo = start - linked_section.address
                        hi = lo + upper - lower
                        linked_coverage[linked_section.index].append((lo, hi))
                        result.coverage.append(span("linked-section", rich.file, linked_section.index, lo, hi))
                        result.boundaries.update(final)
                    starts = {row.address for row in local}
                    source_lines = {row[0]: row for row in rows}
                    reloc = [row for row in object_rows if row["targetSection"] == section.index]
                    for row in local:
                        linked = final.get(row.address + place.start) if place else None
                        record, facts = _record(
                            images, symbols, reloc, final_rows, final_unknown + object_unknown,
                            (name, section, source_lines.get(row.address)),
                            row, linked, row.end if row.end in starts else None,
                            linked.end if linked and linked.end in final else None, place, placements, named, evidence,
                        )
                        if record:
                            result.rows.append(record)
                            result.facts[record["id"]] = facts
                except (ValueError, OSError) as exc:
                    code = str(exc) if str(exc) in {"mapping-mismatch", "placement-mismatch", "undecoded-range",
                                                   "unstable-bytes", "unauthorized-access"} else "inspection-failed"
                    result.errors.append({"range": interval, "reason": code, "evidence": sorted(evidence)})
                    result.gaps.append((interval, "inspection-failed"))
    section_claims = defaultdict(list)
    for s in rich.sections:
        if not s.executable or not s.size:
            continue
        try:
            require(rich.mapped(s.address, s.size, executable=True) == s.offset, "mapping-mismatch")
            owners = [p for p in rich.loads if p.flags & 1 and
                      p.address <= s.address < s.address + s.size <= p.address + p.size]
            require(len(owners) == 1, "mapping-mismatch")
            p = owners[0]
            section_claims[p.index].append((s.address - p.address, s.address + s.size - p.address))
            for a, b in complement(0, s.size, linked_coverage[s.index]):
                result.gaps.append((span("linked-section", rich.file, s.index, a, b), "unclaimed-range"))
        except ValueError:
            result.gaps.append((span("linked-section", rich.file, s.index, 0, s.size), "mapping-mismatch"))
    for p in rich.loads:
        if not p.flags & 1 or not p.memory:
            continue
        for a, b in complement(0, p.memory, section_claims[p.index]):
            result.gaps.append((span("linked-load", rich.file, p.index, a, b), "unclaimed-range"))
    return result
