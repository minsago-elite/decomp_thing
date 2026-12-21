"""Reconstruct placements, listing witnesses and machine proof from native inputs."""

from collections import defaultdict

from .canonical import off, require, rid
from .elf import relocation_key
from .machine import Contribution
from .reconcile import Facts

_OBJECTS = {"caller.o", "callees.o"}
_CALLS = {"ordinary-direct-call", "indirect-call", "other-call"}


def contributions(images, data):
    output = None
    started = False
    result = []
    for index, line in enumerate(data.splitlines(), 1):
        if line == b"Linker script and memory map":
            require(not started, "repeated link map")
            started = True
            continue
        if not started or not line or not line.lstrip().startswith(b"."):
            continue
        fields = line.split()
        if not line[:1].isspace() and len(fields) in (2, 3) and all(x.startswith(b"0x") for x in fields[1:]):
            output = images["rich"].named(fields[0])
        if len(fields) != 4 or not line[:1].isspace():
            continue
        name, address, size, owner = fields
        if owner not in {b"caller.o", b"callees.o"} or not address.startswith(b"0x") or not size.startswith(b"0x"):
            continue
        object_name = owner.decode("ascii")
        section = images[object_name].named(name)
        if section and section.executable:
            require(output and output.executable, "placement-mismatch")
            result.append(Contribution(index, object_name, section.index, output.index,
                                       int(address, 16), int(size, 16)))
    require(started, "missing link map")
    return result


def _assembly(data):
    section = b".text"
    for line in data.splitlines():
        exact = line.strip()
        tokens = exact.partition(b"#")[0].split(maxsplit=1)
        if len(tokens) == 1 and tokens[0] in (b".text", b".data", b".bss"):
            section = tokens[0]
        elif tokens and tokens[0] == b".section":
            section = tokens[1].split(b",", 1)[0].strip().strip(b'"')
        elif tokens:
            require(tokens[0] not in (b".pushsection", b".popsection", b".subsection", b".previous"),
                    "unsupported assembly section switch")
        yield section, exact, tokens


def listing_rows(elf, listing, assembly):
    source = list(_assembly(assembly))
    sections = {s.name: s for s in elf.sections if s.executable}
    rows = defaultdict(list)
    pending = None
    for index, line in enumerate(listing.splitlines(), 1):
        header, separator, text = line.partition(b"\t")
        fields = header.split()
        if len(fields) == 2 and not separator and pending and fields[0].isdigit():
            ordinal = int(fields[0])
            if ordinal == pending[3]:
                if fields[1] and all(byte in b"0123456789ABCDEF" for byte in fields[1]):
                    pending[1] += bytes.fromhex(fields[1].decode("ascii"))
                    continue
        pending = None
        if not separator or len(fields) != 3 or not fields[0].isdigit():
            continue
        if not all(byte in b"0123456789abcdef" for byte in fields[1]) or not all(
            byte in b"0123456789ABCDEF" for byte in fields[2]
        ):
            continue
        ordinal = int(fields[0])
        if not 0 < ordinal <= len(source):
            continue
        name, exact, tokens = source[ordinal - 1]
        if not tokens or name not in sections:
            continue
        operation = tokens[0]
        if operation.startswith(b".") and operation not in (
            b".byte", b".value", b".word", b".long", b".quad", b".fill", b".zero", b".space",
            b".p2align", b".align", b".balign",
        ):
            continue
        require(exact == text.strip(), "listing-mismatch")
        target = None
        if operation in (b"call", b"callq") and len(tokens) == 2:
            proposed = tokens[1].strip().removesuffix(b"@PLT")
            alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_.$"
            if proposed[:1] and proposed[0] in alphabet and all(byte in alphabet + b"0123456789" for byte in proposed):
                target = proposed
        pending = [int(fields[1], 16), bytes.fromhex(fields[2].decode("ascii")), index, ordinal, target]
        rows[sections[name].index].append(pending)
    for index, items in rows.items():
        section = elf.sections[index]
        last = 0
        for start, body, *_ in sorted(items):
            require(last <= start and len(body) <= section.size - start and
                    elf.read(section.offset + start, len(body)) == body, "listing-mismatch")
            last = start + len(body)
    return rows


def placement(rich, obj, section, options):
    if len(options) != 1:
        return None
    match, = options
    output = rich.sections[match.output]
    delta = match.start - output.address
    if (match.source != section.index or obj.sections[match.source] != section
            or match.size != section.size or not 0 <= delta <= output.size - match.size):
        return None
    return match


def _function(symbol):
    return symbol.kind == 2 and symbol.binding == 1 and symbol.visibility == 0 and symbol.size > 0


def _owners(symbols, section, instruction):
    return [s for s in symbols if s.kind == 2 and s.section == section and s.address < instruction.end
            and (s.address + s.size > instruction.address if s.size else s.address >= instruction.address)]


def _containing(options, row):
    if len(options) == 1:
        item, = options
        if _function(item) and item.address <= row.address and item.address + item.size >= row.end:
            return item
    return None


def _intersections(rows, instruction):
    hits = []
    for row in rows:
        start = int(row["offset"], 16)
        end = start + (row["writeBytes"] if row["writeBytes"] is not None else 16)
        if end >= 1 << 64 or start < instruction.end and end > instruction.address:
            hits.append(row)
    return hits


def _at(space, value):
    return None if value is None else {"space": space, "offset": off(value)}


def object_record(images, symbols, object_reloc, final_reloc, unbounded, cell,
                  object_row, linked_row, object_next, linked_next, place, placements, named, evidence, mapping_ok):
    name, section, listed = cell
    obj, rich, stripped = (images[k] for k in (name, "rich", "stripped"))
    kind = object_row.kind
    if kind is None:
        return None, None
    object_owners = _owners(symbols[name], section.index, object_row)
    linked_owners = [] if linked_row is None else _owners(symbols["rich"], place.output, linked_row)
    object_owner = _containing(object_owners, object_row)
    linked_owner = _containing(linked_owners, linked_row) if linked_row else None
    owner = linked_owner if object_owner and linked_owner and (
        object_owner.address + place.start, object_owner.name, object_owner.size
    ) == (linked_owner.address, linked_owner.name, linked_owner.size) else None
    issues = {row.issue for row in (object_row, linked_row) if row is not None and row.issue}
    if max(len(object_owners), len(linked_owners)) > 1:
        issues.add("ambiguous-owner")
    elif owner is None:
        issues.add("unowned")
    elif owner.name != named:
        issues.add("outside-named-caller")
    if place is None:
        issues.add("unplaced-range")
    elif linked_row is None:
        issues.add("placement-mismatch")
    elif not mapping_ok:
        issues.add("mapping-mismatch")
    if kind in ("other-call", "possible-transfer"):
        issues.add("unsupported-encoding")
    if kind.startswith("indirect-"):
        issues.add("indirect-transfer")
    if kind not in _CALLS and kind != "possible-transfer":
        issues.add("unsupported-transfer")
    object_writes = _intersections(object_reloc, object_row)
    linked_writes = _intersections(final_reloc, linked_row) if linked_row else []
    tables = [table for table in unbounded if (table["file"], table["targetSection"]) == (obj.file, section.index)
              or linked_row and table["file"] in (rich.file, stripped.file)]
    destination = linked_row.target if linked_row else None
    targets = [s for s in symbols["rich"] if s.kind == 2 and s.section > 0 and s.address == destination]
    known = targets[0] if len(targets) == 1 and _function(targets[0]) and (
        listed is not None and listed[4] == targets[0].name and targets[0].section < len(rich.sections)) else None
    if kind == "ordinary-direct-call":
        if listed is None or listed[4] is None or listed[1] != object_row.raw:
            issues.add("listing-mismatch")
        if object_next is None or linked_next is None or linked_row.end != linked_next:
            issues.add("missing-successor")
        if len(targets) > 1:
            issues.add("ambiguous-target")
        good_relocation = False
        if len(object_writes) == 1 and listed is not None:
            write, = object_writes
            symbol = next((s for s in symbols[name] if (s.table, s.index) ==
                           (write["symbolTable"], write["symbolIndex"])), None)
            good_relocation = (
                write["encoding"] == "RELA" and write["kind"] in (2, 4) and write["addend"] == -4
                and int(write["offset"], 16) - object_row.address == 1 and int.from_bytes(object_row.raw[1:], "little") == 0
                and symbol is not None and (symbol.name, symbol.binding, symbol.visibility, symbol.section) ==
                (listed[4], 1, 0, 0)
            )
        if not good_relocation:
            issues.add("object-relocation")
        if any(write["writeBytes"] is not None for write in linked_writes):
            issues.add("dynamic-write")
        if tables or any(write["writeBytes"] is None for write in object_writes + linked_writes):
            issues.add("unknown-relocation")
        if owner and owner.name == named and known:
            definitions = []
            for peer in _OBJECTS - {name}:
                for s in symbols[peer]:
                    if not _function(s) or s.name != known.name or not 0 < s.section < len(images[peer].sections):
                        continue
                    candidate_section = images[peer].sections[s.section]
                    selected = placement(rich, images[peer], candidate_section,
                        [option for option in placements if option.name == peer and option.source == s.section])
                    if (selected and candidate_section.executable and selected.output == known.section
                            and (s.address + selected.start, s.size) == (known.address, known.size)
                            and s.address + s.size <= candidate_section.size):
                        output = rich.sections[known.section]
                        try:
                            offset = rich.mapped(known.address, known.size, executable=True)
                        except ValueError:
                            continue
                        if offset - output.offset == known.address - output.address:
                            definitions.append(s)
            if len(definitions) != 1:
                issues.add("placement-mismatch")
        if linked_row and mapping_ok:
            try:
                twin = stripped.read(stripped.mapped(linked_row.address, len(linked_row.raw), True), len(linked_row.raw))
            except ValueError:
                twin = None
                issues.add("mapping-mismatch")
            delta = None if known is None else known.address - 4 - (linked_row.address + 1)
            if (twin != linked_row.raw or delta is None or not -(1 << 31) <= delta < 1 << 31
                    or int.from_bytes(linked_row.raw[1:], "little", signed=True) != delta
                    or object_next is None or linked_next != object_next + place.start):
                issues.add("unstable-bytes")
    locator = ["object", obj.file, section.index, off(object_row.address), place.locator if place else None]
    known_owner = (owner.table, owner.index) if owner else None
    return {
        "id": rid(locator), "locator": locator, "kind": kind, "objectBytes": object_row.raw.hex(),
        "linkedBytes": linked_row.raw.hex() if linked_row else None,
        "listingLine": listed[2] if listed else None, "assemblyLine": listed[3] if listed else None,
        "instruction": _at("elf-va", linked_row.address) if linked_row else _at("elf-section", object_row.address),
        "return": (_at("elf-va", linked_next) if linked_row else _at("elf-section", object_next)) if kind in _CALLS else None,
        "target": _at("elf-va", destination), "objectReturn": off(object_next) if kind in _CALLS and
        object_next is not None else None,
        "objectOwners": [s.extent(obj.file) for s in object_owners],
        "linkedOwners": [s.extent(rich.file) for s in linked_owners],
        "targetSymbols": [s.extent(rich.file) for s in targets],
        "relocations": sorted(object_writes + linked_writes, key=relocation_key),
        "unboundedRelocations": sorted(tables, key=relocation_key), "reasonCodes": sorted(issues),
    }, Facts(known_owner, owner.reference(rich.file) if owner else None, destination, bool(owner and owner.name == named),
             (owner.address, owner.address + owner.size) if owner else None, tuple(evidence))


def geometry(elf):
    """Reconstruct the physical sharing of each executable section interval."""
    usable, ambiguous, assigned = defaultdict(list), defaultdict(list), defaultdict(list)
    executable = [s for s in elf.sections if s.executable and s.size]
    for section in executable:
        cuts = {0, section.size}
        for other in executable:
            for displacement in (other.address - section.address, other.offset - section.offset):
                cuts.update((displacement, displacement + other.size))
        for load in elf.loads:
            virtual = load.address - section.address
            physical = load.offset - section.offset
            cuts.update((virtual, virtual + load.memory, virtual + load.size, physical, physical + load.size))
        boundaries = sorted(cut for cut in cuts if 0 <= cut <= section.size)
        for start, end in zip(boundaries, boundaries[1:]):
            va = section.address + start
            file_pos = section.offset + start
            length = end - start
            overlaps = sum(
                other.address < va + length and va < other.address + other.size or
                other.offset < file_pos + length and file_pos < other.offset + other.size
                for other in executable
            )
            loads = [load for load in elf.loads if load.memory and load.address < va + length
                     and va < load.address + load.memory]
            if overlaps == 1 and len(loads) == 1:
                load, = loads
                try:
                    matches = elf.mapped(va, length, executable=True) == file_pos
                except ValueError:
                    matches = False
                if matches:
                    usable[section.index].append((va, va + length))
                    assigned[load.index].append((va, va + length))
                    continue
            ambiguous[section.index].append((va, va + length))
    return usable, ambiguous, assigned


def linked_record(rich, symbols, section, row, following, final_rows, tables, named, evidence, mapping_ok):
    locator = ["linked", rich.file, section.index, off(row.address - section.address)]
    owners = _owners(symbols, section.index, row)
    owner = _containing(owners, row)
    hits = _intersections(final_rows, row)
    targets = [symbol for symbol in symbols if symbol.address == row.target
               and symbol.kind == 2 and 0 < symbol.section < len(rich.sections)]
    reasons = {"placement-mismatch"}
    if row.issue:
        reasons.add(row.issue)
    if len(owners) > 1:
        reasons.add("ambiguous-owner")
    elif owner is None:
        reasons.add("unowned")
    elif owner.name != named:
        reasons.add("outside-named-caller")
    if not mapping_ok:
        reasons.add("mapping-mismatch")
    if row.kind in ("possible-transfer", "other-call"):
        reasons.add("unsupported-encoding")
    if row.kind.startswith("indirect-"):
        reasons.add("indirect-transfer")
    if row.kind not in _CALLS and row.kind != "possible-transfer":
        reasons.add("unsupported-transfer")
    if row.kind == "ordinary-direct-call":
        reasons.add("object-relocation")
        if following is None:
            reasons.add("missing-successor")
        if any(write["writeBytes"] is not None for write in hits):
            reasons.add("dynamic-write")
        if tables or any(write["writeBytes"] is None for write in hits):
            reasons.add("unknown-relocation")
        if len(targets) > 1:
            reasons.add("ambiguous-target")
    return {
        "id": rid(locator), "locator": locator, "kind": row.kind, "objectBytes": None, "linkedBytes": row.raw.hex(),
        "listingLine": None, "assemblyLine": None, "instruction": _at("elf-va", row.address),
        "return": _at("elf-va", following) if row.kind in _CALLS else None, "target": _at("elf-va", row.target),
        "objectReturn": None, "objectOwners": [], "linkedOwners": [symbol.extent(rich.file) for symbol in owners],
        "targetSymbols": [symbol.extent(rich.file) for symbol in targets], "relocations": hits,
        "unboundedRelocations": tables, "reasonCodes": sorted(reasons),
    }, Facts((owner.table, owner.index) if owner else None, owner.reference(rich.file) if owner else None, row.target,
             bool(owner and owner.name == named), (owner.address, owner.address + owner.size) if owner else None,
             tuple(evidence))
