"""Native DWARF cursors for raw call-site records and exact emitting contexts."""

from dataclasses import dataclass
from io import BytesIO

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.enums import DW_FORM_raw2name, ENUM_DW_AT, ENUM_DW_FORM, ENUM_DW_TAG
from elftools.elf.elffile import ELFFile

from .canonical import canonical, off, require, rid
from .elf import string_at
from .reconcile import Facts, span

F = lambda name: ENUM_DW_FORM["DW_FORM_" + name]
A = lambda name: ENUM_DW_AT["DW_AT_" + name]
T = lambda name: ENUM_DW_TAG["DW_TAG_" + name]

ADDR = {F(name) for name in ("addr", "addrx", "addrx1", "addrx2", "addrx3", "addrx4")}
REF = {F(name) for name in ("ref_addr", "ref1", "ref2", "ref4", "ref8", "ref_udata")}
STANDARD, GNU = T("call_site"), T("GNU_call_site")

FIXED = {F(name): width for name, width in {
    "data1": 1, "data2": 2, "data4": 4, "data8": 8, "flag": 1, "ref1": 1, "ref2": 2,
    "ref4": 4, "ref8": 8, "ref_sig8": 8, "ref_sup4": 4, "ref_sup8": 8,
    "strx1": 1, "strx2": 2, "strx3": 3, "strx4": 4, "addrx1": 1, "addrx2": 2,
    "addrx3": 3, "addrx4": 4,
}.items()}
ULEB = {F(name) for name in ("udata", "ref_udata", "strx", "addrx", "loclistx", "rnglistx",
                            "GNU_addr_index", "GNU_str_index")}
OFFSET = {F(name) for name in ("strp", "line_strp", "strp_sup", "sec_offset", "ref_addr",
                              "GNU_ref_alt", "GNU_strp_alt")}
STRINGS = {F("strp"): b".debug_str", F("line_strp"): b".debug_line_str"}
STRINDEX = {F(name) for name in ("strx", "strx1", "strx2", "strx3", "strx4", "GNU_str_index")}
ADDRINDEX = ADDR - {F("addr")} | {F("GNU_addr_index")}
BLOCK = {F("block1"): 1, F("block2"): 2, F("block4"): 4}


class Cursor:
    def __init__(self, data, offset=0, limit=None):
        self.data, self.position = data, offset
        self.limit = len(data) if limit is None else limit

    def take(self, size):
        start = self.position
        require(0 <= start <= start + size <= self.limit <= len(self.data), "inspection-failed")
        self.position += size
        return self.data[start:self.position]

    def int(self, width):
        return int.from_bytes(self.take(width), "little")

    def leb(self, signed=False):
        value, shift = 0, 0
        for _ in range(10):
            byte = self.int(1)
            value |= (byte & 127) << shift
            shift += 7
            if byte & 128 == 0:
                return value - (1 << shift) if signed and byte & 64 else value
        raise ValueError("inspection-failed")

    def string(self):
        end = self.data.find(b"\0", self.position, self.limit)
        require(end >= 0, "inspection-failed")
        return self.take(end - self.position + 1)[:-1]


@dataclass
class Attribute:
    code: int
    encoded: int
    form: int
    offset: int
    raw: bytes
    value: object


@dataclass
class Node:
    locator: list
    abbreviation: int
    parent: int | None
    attrs: list


@dataclass
class Unit:
    start: int
    size: int
    width: int
    nodes: list


def abbreviation_table(raw, offset):
    cursor = Cursor(raw, offset)
    blocks = {}
    while entry := cursor.leb():
        tag, child = cursor.leb(), cursor.int(1)
        require(entry not in blocks and child in (0, 1), "inspection-failed")
        attrs = []
        while True:
            code, form = cursor.leb(), cursor.leb()
            if code == form == 0:
                break
            require(code > 0 and form > 0, "inspection-failed")
            attrs.append((code, form, cursor.leb(signed=True) if form == F("implicit_const") else None))
        blocks[entry] = (tag, child, attrs)
    return blocks


def read_attribute(cursor, code, encoded, implicit, width):
    start = cursor.position
    form = encoded
    while form == F("indirect"):
        form = cursor.leb()
        if form == F("implicit_const"):
            implicit = cursor.leb(signed=True)
    if form in FIXED:
        value = cursor.int(FIXED[form])
    elif form in OFFSET:
        value = cursor.int(width)
    elif form == F("addr"):
        value = cursor.int(8)
    elif form in ULEB or form == F("sdata"):
        value = cursor.leb(signed=form == F("sdata"))
    elif form == F("string"):
        value = cursor.string()
    elif form in BLOCK:
        value = cursor.take(cursor.int(BLOCK[form]))
    elif form in (F("block"), F("exprloc")):
        value = cursor.take(cursor.leb())
    elif form == F("data16"):
        value = cursor.take(16)
    elif form in (F("implicit_const"), F("flag_present")):
        value = True if form == F("flag_present") else implicit
    else:
        raise ValueError("inspection-failed")
    return Attribute(code, encoded, form, start, cursor.data[start:cursor.position], value)


def walk_cursor(section_index, sections):
    raw, abbrev = sections[b".debug_info"], sections[b".debug_abbrev"]
    cursor = Cursor(raw)
    cache = {}
    while cursor.position < len(raw):
        start = cursor.position
        length = cursor.int(4)
        width = 4
        if length == 0xffffffff:
            width = 8
            length = cursor.int(8)
        require(length > 0 and width + length < 1 << 64, "unsupported-unit")
        end = cursor.position + length
        cursor.limit = end
        require(cursor.int(2) == 5 and cursor.int(1) == 1 and cursor.int(1) == 8,
                "unsupported-unit")
        offset = cursor.int(width)
        if offset not in cache:
            cache[offset] = abbreviation_table(abbrev, offset)
        table = cache[offset]
        stack, nodes = [], []
        while cursor.position < end:
            here = cursor.position
            code = cursor.leb()
            if code == 0:
                require(stack, "inspection-failed")
                stack.pop()
                continue
            require(stack or not nodes, "inspection-failed")
            tag, children, attrs = table[code]
            node = Node(["dwarf", section_index, off(start), off(here), tag], code,
                        stack[-1] if stack else None,
                        [read_attribute(cursor, key, form, value, width) for key, form, value in attrs])
            nodes.append(node)
            if children:
                stack.append(here)
        require(not stack and nodes, "inspection-failed")
        cursor.limit = len(raw)
        yield Unit(start, end - start, width, nodes)


def walk_pyelftools(section_index, sections, rich_bytes):
    """Walk records using pyelftools' abbreviation and form structures.

    Read raw form values without its eager address/string resolution. An invalid
    table index remains a known-width attribute and cannot truncate traversal.
    """
    raw = sections[b".debug_info"]
    reader = ELFFile(BytesIO(rich_bytes)).get_dwarf_info(relocate_dwarf_sections=False)
    for cu in reader.iter_CUs():
        require(cu["version"] == 5 and cu["unit_type"] == "DW_UT_compile"
                and cu["address_size"] == 8, "unsupported-unit")
        width = 4 if cu.structs.dwarf_format == 32 else 8
        size = cu["unit_length"] + (4 if width == 4 else 12)
        end = cu.cu_offset + size
        require(end <= len(raw), "inspection-failed")
        stream = BytesIO(raw[:end])
        leb = cu.structs.the_Dwarf_uleb128
        table = cu.get_abbrev_table()
        stream.seek(cu.cu_die_offset)
        nodes, ancestors = [], []
        while stream.tell() < end:
            here = stream.tell()
            code = leb.parse_stream(stream)
            if not code:
                require(ancestors, "inspection-failed")
                ancestors.pop()
                continue
            require(ancestors or not nodes, "inspection-failed")
            declaration = table.get_abbrev(code)
            tag = declaration["tag"]
            attributes = []
            for spec in declaration["attr_spec"]:
                start = stream.tell()
                form_name = spec.form
                while form_name == "DW_FORM_indirect":
                    form_name = DW_FORM_raw2name[leb.parse_stream(stream)]
                if form_name == "DW_FORM_implicit_const":
                    value = spec.value if form_name == spec.form else cu.structs.the_Dwarf_sleb128.parse_stream(stream)
                else:
                    value = cu.structs.Dwarf_dw_form[form_name].parse_stream(stream)
                attributes.append(Attribute(ENUM_DW_AT.get(spec.name, spec.name), ENUM_DW_FORM[spec.form],
                                            ENUM_DW_FORM[form_name], start, raw[start:stream.tell()], value))
            nodes.append(Node(["dwarf", section_index, off(cu.cu_offset), off(here), ENUM_DW_TAG.get(tag, tag)],
                              code, ancestors[-1] if ancestors else None, attributes))
            if declaration.has_children():
                ancestors.append(here)
        require(not ancestors and nodes and stream.tell() == end, "inspection-failed")
        yield Unit(cu.cu_offset, size, width, nodes)


def unit_inventory(units):
    return [[unit.start, unit.size, [[int(node.locator[3], 16), node.abbreviation] for node in unit.nodes]]
            for unit in units]


def _attribute(node, key):
    if node is None:
        return None
    matches = [attr for attr in node.attrs if attr.code == A(key)]
    return matches[0] if len(matches) == 1 else None


def _indexed(sections, base, table, value, width):
    if base is None or type(base.value) is not int or not 0 <= value < 1 << 64:
        return None
    data = sections.get(table, b"")
    pos = base.value + value * width
    return int.from_bytes(data[pos:pos + width], "little") if pos + width <= len(data) else None


def value_for(attr, unit, all_nodes, sections):
    form, value = attr.form, attr.value
    root = unit.nodes[0]
    try:
        if form in ADDRINDEX:
            address = _indexed(sections, _attribute(root, "addr_base"), b".debug_addr", value, 8)
            return ("address", off(address)) if address is not None else ("unresolved", None)
        if form == F("addr"):
            return "address", off(value)
        if form in REF:
            if form == F("ref_addr"):
                node = all_nodes.get(value)
            elif 0 <= value < unit.size:
                node = all_nodes.get(unit.start + value)
            else:
                node = None
            return ("reference", node.locator) if node else ("unresolved", None)
        if form == F("string"):
            return "string-bytes", bytes(value).hex()
        if form in STRINGS:
            return "string-bytes", string_at(sections[STRINGS[form]], value).hex()
        if form in STRINDEX:
            offset = _indexed(sections, _attribute(root, "str_offsets_base"),
                              b".debug_str_offsets", value, unit.width)
            return "string-bytes", string_at(sections[b".debug_str"], offset).hex()
        if form in (F("sdata"), F("implicit_const")) and -(1 << 63) <= value < 1 << 63:
            return "signed", value
        if form == F("flag_present") or (form == F("flag") and value in (0, 1)):
            return "flag", bool(value) or form == F("flag_present")
        if form in (F("data1"), F("data2"), F("data4"), F("data8"), F("udata")):
            return "unsigned", off(value)
        if form == F("sec_offset"):
            return "section-offset", off(value)
        if form in (F("loclistx"), F("rnglistx")):
            kind = "loclists" if form == F("loclistx") else "rnglists"
            base = _attribute(root, kind + "_base")
            offset = _indexed(sections, base, (".debug_" + kind).encode(), value, unit.width)
            return "section-offset", off(base.value + offset)
        if form in BLOCK or form in (F("block"), F("exprloc"), F("data16")):
            return "bytes", bytes(value).hex()
    except (KeyError, ValueError, TypeError, AttributeError):
        pass
    return "unresolved", None


def _facts_of(node, unit, nodes, sections):
    def decoded(field, kind):
        attr = _attribute(node, field)
        if attr:
            observed, value = value_for(attr, unit, nodes, sections)
            if observed == kind:
                return value
        return None

    name = decoded("name", "string-bytes")
    linkage = decoded("linkage_name", "string-bytes")
    if linkage is None and any(attr.code == A("linkage_name") for attr in node.attrs):
        name = None
    low = decoded("low_pc", "address")
    hi = decoded("high_pc", "address")
    size = decoded("high_pc", "unsigned")
    extent = None
    if low is not None and (hi is not None or size is not None):
        start = int(low, 16)
        end = int(hi, 16) if hi is not None else start + int(size, 16)
        if start < end < 1 << 64:
            extent = start, end
    external = decoded("external", "flag") is True
    return name, linkage, extent, external


def _resolved_definition(node, unit_by_node, nodes, sections, symbols):
    if node is None or node.locator[4] != T("subprogram") or node.parent is None:
        return None
    unit = unit_by_node[int(node.locator[3], 16)]
    if nodes[node.parent] != unit.nodes[0] or any(_attribute(node, flag) is not None
            for flag in ("declaration", "abstract_origin", "specification", "ranges")):
        return None
    name, linkage, extent, external = _facts_of(node, unit, nodes, sections)
    if name is None or linkage not in (None, name) or extent is None or not external:
        return None
    start, end = extent
    entries = [symbol for symbol in symbols if symbol.kind == 2 and symbol.section > 0
               and symbol.address == start]
    if len(entries) != 1:
        return None
    symbol = entries[0]
    if (symbol.name.hex(), symbol.address + symbol.size, symbol.binding, symbol.visibility) != (name, end, 1, 0):
        return None
    return symbol


def _origin(node, parent, unit_by_node, nodes, sections, symbols):
    resolved = _resolved_definition(node, unit_by_node, nodes, sections, symbols)
    if resolved is not None:
        # An external definition in the caller's CU still establishes raw linkage.
        # Machine proof separately requires a definition in another placed object.
        return resolved
    if node is None or node.locator[4] != T("subprogram") or parent is None:
        return None
    unit = unit_by_node[int(node.locator[3], 16)]
    caller_unit = unit_by_node[int(parent.locator[3], 16)]
    if node.parent != int(caller_unit.nodes[0].locator[3], 16) or unit is not caller_unit:
        return None
    flag = _attribute(node, "declaration")
    if flag is None or value_for(flag, unit, nodes, sections) != ("flag", True) or any(
        _attribute(node, field) is not None for field in ("low_pc", "high_pc", "ranges", "abstract_origin",
                                                         "specification")
    ):
        return None
    name, linkage, _, external = _facts_of(node, unit, nodes, sections)
    if name is None or linkage not in (None, name) or not external:
        return None
    matches = []
    for candidate in nodes.values():
        if (candidate.locator[4] == T("subprogram") and
                unit_by_node[int(candidate.locator[3], 16)] is not caller_unit):
            definition = _resolved_definition(candidate, unit_by_node, nodes, sections, symbols)
            if definition is not None and definition.name.hex() == name:
                matches.append(definition)
    return matches[0] if len(matches) == 1 else None


def inspect(elf, rich_bytes, independent, named, evidence):
    if independent:
        from .recon_dwarf import definition, origin, resolve
    else:
        definition, origin, resolve = _resolved_definition, _origin, value_for
    sections = {section.name: elf.section_data(section) for section in elf.sections
                if section.name in {b".debug_info", b".debug_abbrev", b".debug_str", b".debug_line_str",
                                    b".debug_addr", b".debug_str_offsets", b".debug_loclists", b".debug_rnglists"}}
    section = elf.named(b".debug_info")
    if section is None:
        return [], {}, [], [], [], []
    units = []
    gaps, errors = [], []
    try:
        reader = (walk_pyelftools(section.index, sections, rich_bytes) if independent
                  else walk_cursor(section.index, sections))
        for unit in reader:
            units.append(unit)
    except (DWARFError, ELFError, ValueError, TypeError, AttributeError, KeyError, IndexError, AssertionError) as exc:
        end = units[-1].start + units[-1].size if units else 0
        raw = sections[b".debug_info"]
        missing = span("dwarf-section", elf.file, section.index, end, len(raw))
        header = end + (12 if raw[end:end + 4] == b"\xff" * 4 else 4)
        unsupported = len(raw) >= header + 4 and raw[header:header + 4] != b"\x05\x00\x01\x08"
        reason = "unsupported-unit" if str(exc) == "unsupported-unit" or unsupported else "inspection-failed"
        errors.append({"range": missing, "reason": reason, "evidence": sorted(evidence)})
        gaps.append((missing, "inspection-failed"))
        if reason != "inspection-failed":
            gaps.append((missing, reason))
    coverage = [span("dwarf-section", elf.file, section.index, unit.start, unit.start + unit.size)
                for unit in units]
    rows, facts = [], {}
    nodes = {int(node.locator[3], 16): node for unit in units for node in unit.nodes}
    unit_by_node = {int(node.locator[3], 16): unit for unit in units for node in unit.nodes}
    symbols = list(elf.symbols())
    for unit in units:
        children = {}
        for node in unit.nodes:
            children.setdefault(node.parent, []).append(node.locator)
        for node in unit.nodes:
            if node.locator[4] not in (STANDARD, GNU):
                continue
            attrs = []
            reasons = set()
            parent = nodes.get(node.parent)
            for i, attr in enumerate(node.attrs):
                kind, decoded = resolve(attr, unit, nodes, sections)
                if kind == "unresolved":
                    reasons.add("unsupported-form")
                attrs.append({"ordinal": i, "code": attr.code, "form": attr.form,
                              "encodedForm": attr.encoded, "offset": off(attr.offset), "raw": attr.raw.hex(),
                              "decodedKind": kind, "decoded": decoded})
            coordinates = []
            for key in ("call_pc", "call_return_pc"):
                detail = [attr for attr in attrs if attr["code"] == A(key)]
                if len(detail) > 1 or detail and (detail[0]["form"] not in ADDR
                                                 or detail[0]["decodedKind"] != "address"):
                    reasons.add("unsupported-form")
                coordinates.append(detail[0] if detail else None)
            if coordinates == [None, None]:
                reasons.add("missing-coordinate")
            standard = node.locator[4] == STANDARD
            if not standard:
                reasons.add("unsupported-tag")
            references = [a for a in attrs if a["code"] == A("call_origin" if standard else "abstract_origin")]
            origins = {canonical(a["decoded"]): a["decoded"] for a in references
                       if a["decodedKind"] == "reference"}
            target = None
            if not references:
                reasons.add("missing-origin")
            elif len(references) != 1 or references[0]["form"] not in REF or not origins:
                reasons.update(("unsupported-origin", "unsupported-form"))
            else:
                referenced = nodes[int(next(iter(origins.values()))[3], 16)]
                if referenced.locator[4] != T("subprogram"):
                    reasons.add("unsupported-origin")
                else:
                    target = origin(referenced, parent, unit_by_node, nodes, sections, symbols)
                    if target is None:
                        reasons.add("missing-linkage")
            tail = [attr for attr in attrs if attr["code"] == A("call_tail_call")]
            if tail and (len(tail) != 1 or tail[0]["decodedKind"] != "flag"
                         or tail[0]["form"] not in (F("flag"), F("flag_present"))):
                reasons.add("unsupported-form")
            if any(attr["decoded"] is True for attr in tail):
                reasons.add("tail-call")
            if any(attr["code"] in (A("call_target"), A("call_target_clobbered")) for attr in attrs):
                reasons.add("indirect-transfer")
            owner = definition(parent, unit_by_node, nodes, sections, symbols)
            if parent and parent.locator[4] in (T("lexical_block"), T("inlined_subroutine")):
                reasons.add("nested-parent")
            elif parent and owner is None:
                reasons.add("wrong-parent")
            if owner is None:
                reasons.add("unowned")
            elif owner.name != named:
                reasons.add("outside-named-caller")
            ancestors = []
            pending = nodes.get(parent.parent) if parent else None
            while pending:
                ancestors.append(pending.locator)
                pending = nodes.get(pending.parent)
            record = {"id": rid(node.locator), "locator": node.locator, "parent": parent.locator if parent else None,
                      "ancestors": ancestors, "children": children.get(int(node.locator[3], 16), []),
                      "instruction": coordinates[0], "return": coordinates[1], "attributes": attrs,
                      "origins": [origins[key] for key in sorted(origins)], "reasonCodes": sorted(reasons)}
            rows.append(record)
            facts[record["id"]] = Facts((owner.table, owner.index) if owner else None,
                                        owner.reference(elf.file) if owner else None,
                                        target.address if target else None, bool(owner and owner.name == named),
                                        (owner.address, owner.address + owner.size) if owner else None, tuple(evidence))
    return rows, facts, coverage, gaps, errors, unit_inventory(units)
