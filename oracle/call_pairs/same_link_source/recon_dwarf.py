"""Resolve pyelftools' DWARF walk without the producer's value or linkage decisions."""

from collections import defaultdict
from io import BytesIO

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.enums import DW_FORM_raw2name, ENUM_DW_AT, ENUM_DW_FORM, ENUM_DW_TAG
from elftools.elf.elffile import ELFFile

from .canonical import canonical, off, require, rid
from .dwarf import A, DEBUG_SECTIONS, F, T, Attribute, Node, Unit
from .reconcile import Facts, span

_PC_FORMS = frozenset(map(F, ("addr", "addrx", "addrx1", "addrx2", "addrx3", "addrx4")))
_ORIGIN_FORMS = frozenset(map(F, ("ref1", "ref2", "ref4", "ref8", "ref_udata", "ref_addr")))
_FLAGS = (F("flag"), F("flag_present"))


def _index(unit, sections, field, table, index, width):
    bases = [attr.value for attr in unit.nodes[0].attrs if attr.code == A(field)]
    if len(bases) != 1 or type(bases[0]) is not int or index < 0:
        return None
    start = bases[0] + index * width
    payload = sections.get(b".debug_" + table, b"")
    if 0 <= start <= len(payload) - width:
        return int.from_bytes(payload[start:start + width], "little")
    return None


def _string(payload, offset):
    if not 0 <= offset < len(payload):
        return None
    text, terminal, _ = payload[offset:].partition(b"\0")
    return text.hex() if terminal else None


def resolve(attr, unit, nodes, sections):
    form = DW_FORM_raw2name.get(attr.form, "").removeprefix("DW_FORM_")
    value = attr.value
    unresolved = "unresolved", None
    try:
        if form == "addr":
            return "address", off(value)
        if form.startswith("addrx") or form == "GNU_addr_index":
            address = _index(unit, sections, "addr_base", b"addr", value, 8)
            return unresolved if address is None else ("address", off(address))
        if form in {"ref_addr", "ref1", "ref2", "ref4", "ref8", "ref_udata"}:
            if form == "ref_addr":
                node = nodes.get(value)
            else:
                node = next((candidate for candidate in unit.nodes
                             if int(candidate.locator[3], 16) - unit.start == value), None)
            return unresolved if node is None else ("reference", node.locator)
        if form == "string":
            return "string-bytes", bytes(value).hex()
        if form in ("strp", "line_strp"):
            section = b".debug_str" if form == "strp" else b".debug_line_str"
            decoded = _string(sections.get(section, b""), value)
            return unresolved if decoded is None else ("string-bytes", decoded)
        if form.startswith("strx") or form == "GNU_str_index":
            offset = _index(unit, sections, "str_offsets_base", b"str_offsets", value, unit.width)
            decoded = _string(sections.get(b".debug_str", b""), offset) if offset is not None else None
            return unresolved if decoded is None else ("string-bytes", decoded)
        if form == "flag_present":
            return "flag", True
        if form == "flag" and value in (0, 1):
            return "flag", value == 1
        if form in {"data1", "data2", "data4", "data8", "udata"}:
            return "unsigned", off(value)
        if form in {"sdata", "implicit_const"} and -(1 << 63) <= value < 1 << 63:
            return "signed", value
        if form == "sec_offset":
            return "section-offset", off(value)
        if form in {"loclistx", "rnglistx"}:
            table = "loclists" if form == "loclistx" else "rnglists"
            offset = _index(unit, sections, table + "_base", table.encode(), value, unit.width)
            base = next((attr.value for attr in unit.nodes[0].attrs if attr.code == A(table + "_base")), None)
            return unresolved if offset is None else ("section-offset", off(base + offset))
        if form in {"block", "block1", "block2", "block4", "exprloc", "data16"}:
            return "bytes", bytes(value).hex()
    except (ValueError, TypeError, AttributeError):
        return unresolved
    return unresolved


def _values(node, unit, nodes, sections):
    return {code: [resolve(attr, unit, nodes, sections) for attr in node.attrs if attr.code == A(code)]
            for code in ("name", "linkage_name", "external", "declaration", "low_pc", "high_pc",
                         "abstract_origin", "specification", "ranges")}


def _single(values, key, kind):
    entries = values[key]
    return entries[0][1] if len(entries) == 1 and entries[0][0] == kind else None


def _external_name(values):
    name = _single(values, "name", "string-bytes")
    link = values["linkage_name"]
    if name is not None and values["external"] == [("flag", True)] and (
        not link or link == [("string-bytes", name)]
    ):
        return bytes.fromhex(name)
    return None


def definition(node, units, nodes, sections, symbols):
    if node is None or node.locator[-1] != T("subprogram"):
        return None
    unit_offset = int(node.locator[3], 16)
    unit = units[unit_offset]
    if node.parent != int(unit.nodes[0].locator[3], 16):
        return None
    values = _values(node, unit, nodes, sections)
    if any(values[key] for key in ("declaration", "abstract_origin", "specification", "ranges")):
        return None
    name = _external_name(values)
    low = _single(values, "low_pc", "address")
    if low is None or name is None or len(values["high_pc"]) != 1:
        return None
    kind, upper = values["high_pc"][0]
    if kind not in ("address", "unsigned"):
        return None
    start = int(low, 16)
    end = int(upper, 16)
    if kind == "unsigned":
        end += start
    if not start < end < 1 << 64:
        return None
    entries = [item for item in symbols if item.kind == 2 and item.section > 0 and item.address == start]
    if len(entries) != 1:
        return None
    symbol, = entries
    return symbol if symbol.name == name and symbol.binding == 1 and symbol.visibility == 0 and (
        symbol.size == end - start) else None


def _root_string(unit, field, nodes, sections):
    top = unit.nodes[0]
    fields = [resolve(attr, unit, nodes, sections) for attr in top.attrs if attr.code == A(field)]
    if top.locator[-1] == T("compile_unit") and len(fields) == 1 and fields[0][0] == "string-bytes":
        return bytes.fromhex(fields[0][1])
    return None


def origin(node, parent, units, nodes, sections, symbols, registration):
    if node is None or node.locator[-1] != T("subprogram"):
        return None
    direct = definition(node, units, nodes, sections, symbols)
    if direct is not None or parent is None:
        return direct
    unit = units[int(node.locator[3], 16)]
    if parent.locator[2] != node.locator[2] or node.parent != int(unit.nodes[0].locator[3], 16):
        return None
    values = _values(node, unit, nodes, sections)
    if values["declaration"] != [("flag", True)] or any(values[key] for key in (
        "low_pc", "high_pc", "abstract_origin", "specification", "ranges"
    )):
        return None
    name = _external_name(values)
    if name is None:
        return None
    if registration is None:
        return None
    compilation_units = {item.start: item for item in units.values()}
    entries = defaultdict(list)
    for item in compilation_units.values():
        path = _root_string(item, "name", nodes, sections)
        folder = registration.directory
        if folder is not None:
            if _root_string(item, "comp_dir", nodes, sections) != folder:
                continue
            if path is not None:
                path = path.removeprefix(folder + b"/")
        entries[path].append(item)
    companions = entries[registration.companion]
    if unit not in entries[registration.caller] or len(companions) != 1 or companions[0] is unit:
        return None
    matches = [definition(item, units, nodes, sections, symbols) for item in companions[0].nodes]
    exact = [symbol for symbol in matches if symbol is not None and symbol.name == name]
    return exact[0] if len(exact) == 1 else None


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


def _coordinates(fields):
    coordinates, issues = [], set()
    for code in (A("call_pc"), A("call_return_pc")):
        entries = fields[code]
        first = next(iter(entries), None)
        coordinates.append(first)
        if first is not None and (len(entries) != 1 or first["form"] not in _PC_FORMS
                                  or first["decodedKind"] != "address"):
            issues.add("unsupported-form")
    if not any(coordinates):
        issues.add("missing-coordinate")
    return coordinates, issues


def _origin_ref(entries, nodes):
    locators = {tuple(attr["decoded"]) for attr in entries if attr["decodedKind"] == "reference"}
    ordered = sorted((list(key) for key in locators), key=canonical)
    if not entries:
        return ordered, None, {"missing-origin"}
    if len(entries) != 1 or entries[0]["form"] not in _ORIGIN_FORMS or not ordered:
        return ordered, None, {"unsupported-origin", "unsupported-form"}
    referenced = nodes[int(ordered[0][3], 16)]
    if referenced.locator[-1] != T("subprogram"):
        return ordered, None, {"unsupported-origin"}
    return ordered, referenced, set()


def inspect(elf, rich_bytes, named, evidence, registration=None):
    """Reconstruct raw sites, emitting contexts and verified coverage from the typed bytes."""
    section = elf.named(b".debug_info")
    if section is None:
        return [], {}, [], [], [], []
    sections = {item.name: elf.section_data(item) for item in elf.sections if item.name in DEBUG_SECTIONS}
    inventory, prefix, coverage, gaps, errors = [], [], [], [], []
    verified_end = 0
    try:
        for unit in walk_pyelftools(section.index, sections, rich_bytes):
            require(unit.start == verified_end, "inspection-failed")
            prefix.append(unit)
            verified_end = unit.start + unit.size
            coverage.append(span("dwarf-section", elf.file, section.index, unit.start, verified_end))
            inventory.append([unit.start, unit.size, [[int(die.locator[3], 16), die.abbreviation]
                                                      for die in unit.nodes]])
        require(verified_end == section.size, "inspection-failed")
    except (DWARFError, ELFError, ValueError, TypeError, AttributeError, KeyError,
            IndexError, AssertionError) as exc:
        remainder = sections[b".debug_info"][verified_end:]
        header = 12 if remainder.startswith(b"\xff\xff\xff\xff") else 4
        fields = remainder[header:header + 4]
        unsupported = (len(fields) == 4 and
                       (int.from_bytes(fields[:2], "little"), fields[2], fields[3]) != (5, 1, 8))
        reason = "unsupported-unit" if unsupported or str(exc) == "unsupported-unit" else "inspection-failed"
        missing = span("dwarf-section", elf.file, section.index, verified_end, section.size)
        errors.append({"range": missing, "reason": reason, "evidence": sorted(evidence)})
        gaps.append((missing, "inspection-failed"))
        if unsupported or reason == "unsupported-unit":
            gaps.append((missing, "unsupported-unit"))

    nodes, units, children = {}, {}, defaultdict(list)
    for unit in prefix:
        for die in unit.nodes:
            offset = int(die.locator[3], 16)
            nodes[offset], units[offset] = die, unit
            children[die.parent].append(die.locator)
    records, proofs = [], {}
    symbols = list(elf.symbols())
    for address, die in nodes.items():
        tag = die.locator[-1]
        if tag not in (T("call_site"), T("GNU_call_site")):
            continue
        attrs = []
        fields = defaultdict(list)
        for ordinal, attr in enumerate(die.attrs):
            kind, value = resolve(attr, units[address], nodes, sections)
            item = {"ordinal": ordinal, "code": attr.code, "form": attr.form, "encodedForm": attr.encoded,
                    "offset": off(attr.offset), "raw": attr.raw.hex(), "decodedKind": kind, "decoded": value}
            attrs.append(item)
            fields[attr.code].append(item)
        (pc, ret), issues = _coordinates(fields)
        if any(item["decodedKind"] == "unresolved" for item in attrs):
            issues.add("unsupported-form")
        origin_code = A("call_origin") if tag == T("call_site") else A("abstract_origin")
        if tag != T("call_site"):
            issues.add("unsupported-tag")
        origins, referenced, origin_issues = _origin_ref(fields[origin_code], nodes)
        issues.update(origin_issues)
        parent = nodes.get(die.parent)
        callee = origin(referenced, parent, units, nodes, sections, symbols, registration)
        if referenced and callee is None:
            issues.add("missing-linkage")
        flags = fields[A("call_tail_call")]
        if any(flag["decoded"] is True for flag in flags):
            issues.add("tail-call")
        if flags and (len(flags) > 1 or flags[0]["form"] not in _FLAGS or flags[0]["decodedKind"] != "flag"):
            issues.add("unsupported-form")
        if fields[A("call_target")] or fields[A("call_target_clobbered")]:
            issues.add("indirect-transfer")

        owner = definition(parent, units, nodes, sections, symbols)
        selected_owner = owner is not None and owner.name == named
        if owner is None:
            issues.add("unowned")
            if parent:
                issues.add("nested-parent" if parent.locator[-1] in (T("lexical_block"), T("inlined_subroutine"))
                           else "wrong-parent")
        elif not selected_owner:
            issues.add("outside-named-caller")
        ancestry = []
        current = parent
        while current is not None:
            ancestry.append(current.locator)
            current = nodes.get(current.parent)
        key = rid(die.locator)
        records.append({"id": key, "locator": die.locator, "parent": ancestry[0] if ancestry else None,
                        "ancestors": ancestry[1:], "children": children[address], "instruction": pc, "return": ret,
                        "attributes": attrs, "origins": origins, "reasonCodes": sorted(issues)})
        proofs[key] = Facts(
            (owner.table, owner.index) if owner else None, owner.reference(elf.file) if owner else None,
            callee.address if callee else None, selected_owner, (owner.address, owner.address + owner.size)
            if owner else None, tuple(evidence))
    return records, proofs, coverage, gaps, errors, inventory
