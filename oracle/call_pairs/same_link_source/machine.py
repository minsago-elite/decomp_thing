"""Reconstruct covered machine transfers without DWARF or recovery input."""

from collections import defaultdict
from dataclasses import dataclass
import re
import subprocess

from .canonical import off, require, rid
from .elf import intersect_relocations, overflowing_write, relocation_key
from .reconcile import CALLS, Facts, complement, span, union

OBJECTS = ("caller.o", "callees.o")
_MAP_START = b"Linker script and memory map"
_MAP_OUTPUT = re.compile(rb"^(\.[^\s]+)\s+0x[0-9a-f]+(?:\s+0x[0-9a-f]+)?\s*$")
_MAP_INPUT = re.compile(rb"^\s+(\.[^\s]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s*$")
_LISTED = re.compile(rb"^\s*(\d+)\s+([0-9a-f]+)\s+([0-9A-F]+) \s*\t(.*)$")
_CONTINUATION = re.compile(rb"^\s*(\d+)\s+([0-9A-F]+)\s*$")
_CALL = re.compile(rb"callq?\s+([A-Za-z_.$][\w.$]*)(?:@PLT)?")
_ASSEMBLY_SECTION = re.compile(rb'^\.section\s+"?([^"\s,]+)')
_EMITTING_DIRECTIVE = re.compile(rb"^\.(byte|value|word|long|quad|fill|zero|space)\b")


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
            if name in executable and body and (not body.startswith(b".") or _EMITTING_DIRECTIVE.match(body)):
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
            object_row, linked_row, object_next, linked_next, place, placements, named, evidence, mapping_ok):
    name, source, line = cell
    obj, rich, stripped = images[name], images["rich"], images["stripped"]
    kind = object_row.kind
    if kind is None:
        return None, None
    locator = ["object", obj.file, source.index, off(object_row.address),
               place.locator if place else None]
    reasons = {row.issue for row in (object_row, linked_row) if row and row.issue}
    vo = _owners(symbols[name], source.index, object_row.address, object_row.end)
    oo = _whole(vo, object_row.address, object_row.end)
    linked_section = rich.sections[place.output] if place is not None else None
    vl = _owners(symbols["rich"], linked_section.index, linked_row.address, linked_row.end) if linked_row else []
    lo = _whole(vl, linked_row.address, linked_row.end) if linked_row else None
    linked_valid = linked_row is not None and _same_owner(oo, lo, place)
    linked_owner_proved = linked_valid or kind == "possible-transfer" and mapping_ok and _global(lo)
    if len(vo) > 1 or len(vl) > 1:
        reasons.add("ambiguous-owner")
    elif not linked_owner_proved:
        reasons.add("unowned")
    elif lo.name != named:
        reasons.add("outside-named-caller")
    if place is None:
        reasons.add("unplaced-range")
    elif linked_row is None:
        reasons.add("placement-mismatch")
    elif not mapping_ok:
        reasons.add("mapping-mismatch")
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
    if any(overflowing_write(row) for row in obj_rels + final_rels):
        reasons.add("arithmetic-overflow")
    target = linked_row.target if linked_row else None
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
        if any(row["writeBytes"] is not None and not overflowing_write(row) for row in final_rels):
            reasons.add("dynamic-write")
        if unknown or any(row["writeBytes"] is None for row in obj_rels + final_rels):
            reasons.add("unknown-relocation")
        if linked_valid and lo.name == named and exact is not None:
            definitions = []
            for peer in OBJECTS:
                if peer == name:
                    continue
                for symbol in symbols[peer]:
                    if (not _global(symbol) or symbol.kind != 2 or symbol.name != exact.name
                            or not 0 < symbol.section < len(images[peer].sections)):
                        continue
                    section = images[peer].sections[symbol.section]
                    candidate = _exact_place(rich, images[peer], section,
                        [p for p in placements if p.name == peer and p.source == symbol.section])
                    if (candidate is not None and section.executable and symbol.address + symbol.size <= section.size
                            and candidate.output == exact.section and _same_owner(symbol, exact, candidate)
                            and _section_mapped(rich, rich.sections[exact.section], exact.address,
                                                exact.address + exact.size)):
                        definitions.append(symbol)
            if len(definitions) != 1:
                reasons.add("placement-mismatch")
        if linked_row is not None and mapping_ok:
            try:
                offset = stripped.mapped(linked_row.address, len(linked_row.raw), executable=True)
                stripped_bytes = stripped.read(offset, len(linked_row.raw))
            except ValueError:
                stripped_bytes = None
                reasons.add("mapping-mismatch")
            delta = target - linked_row.end if target is not None else None
            if (stripped_bytes != linked_row.raw or exact is None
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
    key = (lo.table, lo.index) if linked_owner_proved else None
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


def _section_mapped(elf, section, start, end):
    try:
        offset = elf.mapped(start, end - start, executable=True)
    except ValueError:
        return False
    if offset != section.offset + start - section.address:
        return False
    return not any(
        peer.index != section.index and peer.executable and peer.size and
        (start < peer.address + peer.size and peer.address < end or
         offset < peer.offset + peer.size and peer.offset < offset + end - start)
        for peer in elf.sections
    )


def _parts(start, end, bounds):
    cuts = sorted({start, end, *(p for p in bounds if start < p < end)})
    return zip(cuts, cuts[1:])


def _geometry(rich):
    """Partition executable sections and loads before assigning physical bytes."""
    sections = [s for s in rich.sections if s.executable and s.size]
    good, bad, allocated = defaultdict(list), defaultdict(list), defaultdict(list)
    for section in sections:
        end = section.address + section.size
        shift = section.address - section.offset
        bounds = []
        for load in rich.loads:
            bounds.extend((load.address, load.address + load.size, load.address + load.memory,
                           load.offset + shift, load.offset + load.size + shift))
        for peer in sections:
            bounds.extend((peer.address, peer.address + peer.size, peer.offset + shift,
                           peer.offset + peer.size + shift))
        for a, b in _parts(section.address, end, bounds):
            if _section_mapped(rich, section, a, b):
                good[section.index].append((a, b))
                load = next(row for row in rich.loads if row.address <= a < row.address + row.size)
                allocated[load.index].append((a, b))
            else:
                bad[section.index].append((a, b))
    return good, bad, allocated


def _linked_record(rich, symbols, sections, row, following, final_rows, tables,
                   named, evidence, mapping_ok):
    loc = ["linked", rich.file, sections.index, off(row.address - sections.address)]
    candidates = _owners(symbols, sections.index, row.address, row.end)
    owner = _whole(candidates, row.address, row.end)
    reasons = {"placement-mismatch"}
    if row.issue:
        reasons.add(row.issue)
    if len(candidates) > 1:
        reasons.add("ambiguous-owner")
    elif not _global(owner):
        reasons.add("unowned")
    elif owner.name != named:
        reasons.add("outside-named-caller")
    if not mapping_ok:
        reasons.add("mapping-mismatch")
    if row.kind not in CALLS | {"possible-transfer"}:
        reasons.add("unsupported-transfer")
    if row.kind in {"indirect-call", "indirect-jump"}:
        reasons.add("indirect-transfer")
    if row.kind in {"other-call", "possible-transfer"}:
        reasons.add("unsupported-encoding")
    hits = intersect_relocations(final_rows, row.address, row.end)
    if any(overflowing_write(write) for write in hits):
        reasons.add("arithmetic-overflow")
    targets = [s for s in symbols if s.kind == 2 and 0 < s.section < len(rich.sections)
               and s.address == row.target]
    if row.kind == "ordinary-direct-call":
        reasons.add("object-relocation")
        if following is None:
            reasons.add("missing-successor")
        if any(r["writeBytes"] is not None and not overflowing_write(r) for r in hits):
            reasons.add("dynamic-write")
        if tables or any(r["writeBytes"] is None for r in hits):
            reasons.add("unknown-relocation")
        if len(targets) > 1:
            reasons.add("ambiguous-target")
    record = {
        "id": rid(loc), "locator": loc, "kind": row.kind, "objectBytes": None, "linkedBytes": row.raw.hex(),
        "listingLine": None, "assemblyLine": None, "instruction": _located("elf-va", row.address),
        "return": _located("elf-va", following) if row.kind in CALLS else None,
        "target": _located("elf-va", row.target), "objectReturn": None, "objectOwners": [],
        "linkedOwners": [s.extent(rich.file) for s in candidates],
        "targetSymbols": [s.extent(rich.file) for s in targets], "relocations": hits,
        "unboundedRelocations": tables, "reasonCodes": sorted(reasons),
    }
    key = (owner.table, owner.index) if _global(owner) else None
    return record, Facts(key, owner.reference(rich.file) if key else None, row.target,
                         bool(key and owner.name == named),
                         (owner.address, owner.address + owner.size) if key else None, tuple(evidence))


def inspect(images, placements, listings, decoder, named, evidence):
    """Read projected bytes, preserving independently observed transfers and failures."""
    rich, stripped = images["rich"], images["stripped"]
    result = Inspection([], {}, [], [], [], {}, placements)
    symbols = {name: list(elf.symbols()) for name, elf in images.items() if name != "stripped"}
    final_rows, final_unknown = [], []
    for elf in (rich, stripped):
        rows, unknown = elf.relocations()
        final_rows.extend(rows)
        final_unknown.extend(unknown)
    final_rows.sort(key=relocation_key)
    final_unknown.sort(key=relocation_key)
    good, bad, allocated = _geometry(rich)
    linked = defaultdict(dict)
    linked_attempts = defaultdict(list)
    local_spans = []
    potential_matches = defaultdict(list)
    emitted = set()

    def window(elf, section, lower, upper, axis):
        address = section.address if axis == "linked-section" else 0
        interval = span(axis, elf.file, section.index, lower, upper)
        try:
            code = elf.read(section.offset + lower, upper - lower)
            rows, failure = decoder(elf.file, section.index, address + lower, code)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            rows = []
            failure = "unauthorized-access" if str(error) == "unauthorized-access" else "inspection-failed"
        if failure:
            start = rows[-1].end - address if rows else lower
            interval = span(axis, elf.file, section.index, start, upper)
            error = {"range": interval, "reason": failure, "evidence": sorted(evidence)}
            if error not in result.errors:
                result.errors.append(error)
                result.gaps.append((interval, "inspection-failed"))
                if failure == "undecoded-range":
                    result.gaps.append((interval, failure))
        return rows

    for name in OBJECTS:
        obj = images[name]
        sections = [section for section in obj.sections if section.executable and section.size]
        object_rows, object_unknown = obj.relocations({section.index for section in sections})
        for section in sections:
            rows = listings[name].get(section.index, [])
            source_lines = {row[0]: row for row in rows}
            intervals = union([(row[0], row[0] + len(row[1])) for row in rows])
            for a, b in complement(0, section.size, intervals):
                result.gaps.append((span("object-section", obj.file, section.index, a, b), "unlisted-range"))
            place = _exact_place(rich, obj, section, [p for p in placements if p.name == name and
                                                   p.source == section.index])
            if place is None:
                result.gaps.append((span("object-section", obj.file, section.index, 0, section.size),
                                    "unplaced-range"))
            relocations = [row for row in object_rows if row["targetSection"] == section.index]
            for lower, upper in intervals:
                local = window(obj, section, lower, upper, "object-section")
                if local:
                    result.coverage.append(span("object-section", obj.file, section.index, lower, local[-1].end))
                local_spans.append((name, section, place, local, source_lines, relocations, object_unknown))
                if place is None:
                    continue
                output = rich.sections[place.output]
                start = place.start + lower - output.address
                end = start + upper - lower
                if (start, end) not in linked_attempts[output.index]:
                    linked_attempts[output.index].append((start, end))
                    for row in window(rich, output, start, end, "linked-section"):
                        prior = linked[output.index].setdefault(row.address, row)
                        if prior != row:
                            interval = span("linked-section", rich.file, output.index, row.address - output.address,
                                            row.end - output.address)
                            error = {"range": interval, "reason": "placement-mismatch", "evidence": sorted(evidence)}
                            if error not in result.errors:
                                result.errors.append(error)
                            result.gaps.append((interval, "placement-mismatch"))
                for row in local:
                    key = place.output, row.address + place.start
                    peer = linked[place.output].get(key[1])
                    if _same_transfer(row, peer):
                        potential_matches[key].append(row)

    for name, section, place, local, lines, relocations, unknown in local_spans:
        starts = {row.address for row in local}
        for row in local:
            if row.kind is None:
                continue
            peer, following, mapping_ok = None, None, True
            if place is not None:
                key = place.output, row.address + place.start
                if potential_matches[key] == [row]:
                    peer = linked[place.output][key[1]]
                    emitted.add(key)
                    output = rich.sections[place.output]
                    mapping_ok = _section_mapped(rich, output, peer.address, peer.end)
                    if peer.end in linked[place.output] and mapping_ok:
                        next_row = linked[place.output][peer.end]
                        if _section_mapped(rich, output, next_row.address, next_row.end):
                            following = peer.end
            record, facts = _record(
                images, symbols, relocations, final_rows, final_unknown + unknown,
                (name, section, lines.get(row.address)), row, peer, _successor(row, starts),
                following, place, placements, named, evidence, mapping_ok,
            )
            result.rows.append(record)
            result.facts[record["id"]] = facts

    for section in (s for s in rich.sections if s.executable and s.size):
        observed = linked[section.index]
        decoded = union([(row.address, row.end) for row in observed.values()])
        for a, b in good[section.index]:
            for c, d in decoded:
                if max(a, c) < min(b, d):
                    result.coverage.append(span("linked-section", rich.file, section.index,
                                                max(a, c) - section.address, min(b, d) - section.address))
        for a, b in bad[section.index]:
            result.gaps.append((span("linked-section", rich.file, section.index,
                                     a - section.address, b - section.address), "mapping-mismatch"))
        for a, b in complement(0, section.size, linked_attempts[section.index]):
            for c, d in good[section.index]:
                start, end = max(a, c - section.address), min(b, d - section.address)
                if start < end:
                    result.gaps.append((span("linked-section", rich.file, section.index, start, end),
                                        "unclaimed-range"))
        for row in observed.values():
            mapped = _section_mapped(rich, section, row.address, row.end)
            if mapped:
                result.boundaries[row.address] = row
            if row.kind is None or (section.index, row.address) in emitted:
                continue
            next_row = observed.get(row.end)
            following = row.end if next_row and mapped and _section_mapped(
                rich, section, next_row.address, next_row.end) else None
            record, facts = _linked_record(rich, symbols["rich"], section, row, following,
                                          final_rows, final_unknown, named, evidence, mapped)
            result.rows.append(record)
            result.facts[record["id"]] = facts

    for load in rich.loads:
        if load.flags & 1 == 0 or not load.memory:
            continue
        end = load.address + load.memory
        cuts = [load.address + load.size]
        for peer in rich.loads:
            cuts.extend((peer.address, peer.address + peer.memory, load.address + peer.offset - load.offset,
                         load.address + peer.offset + peer.size - load.offset))
        for section in rich.sections:
            if section.executable:
                cuts.extend((section.address, section.address + section.size))
        for a, b in complement(load.address, end, allocated[load.index]):
            for c, d in _parts(a, b, cuts):
                if c >= load.address + load.size:
                    ambiguous = any(peer != load and c < peer.address + peer.memory and peer.address < d
                                    for peer in rich.loads if peer.memory)
                else:
                    try:
                        rich.mapped(c, d - c, executable=True)
                        ambiguous = any(s.executable and c < s.address + s.size and s.address < d
                                        for s in rich.sections if s.size)
                    except ValueError:
                        ambiguous = True
                result.gaps.append((span("linked-load", rich.file, load.index, c - load.address, d - load.address),
                                    "mapping-mismatch" if ambiguous else "unclaimed-range"))
    return result


def _same_transfer(row, peer):
    return peer is not None and peer.kind == row.kind and len(peer.raw) == len(row.raw)


def _successor(row, starts):
    return row.end if row.end in starts else None


def covered(boundaries, row, checked):
    from .reconcile import coordinate

    start, end = checked.extent
    for kind in ("instruction", "return"):
        address = coordinate(row, "dwarf", kind)
        if address is None:
            continue
        if kind == "instruction":
            matches = [insn for point, insn in boundaries.items()
                       if start <= address < end and point <= address < insn.end]
        else:
            matches = [insn for point, insn in boundaries.items()
                       if start < address <= end and point < address <= insn.end
                       and (address in boundaries or address < insn.end)]
        if len(matches) != 1:
            return False
        predecessor, = matches
        if predecessor.kind == "possible-transfer" and address == (
                predecessor.address if kind == "instruction" else predecessor.end):
            return False
    return True
