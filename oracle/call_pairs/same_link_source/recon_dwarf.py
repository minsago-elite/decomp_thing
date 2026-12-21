"""Resolve pyelftools' DWARF walk without the producer's value or linkage decisions."""

from elftools.dwarf.enums import DW_FORM_raw2name

from .canonical import off
from .dwarf import A, T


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


def origin(node, parent, units, nodes, sections, symbols):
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
    matches = []
    for candidate in nodes.values():
        if candidate.locator[2] != node.locator[2]:
            symbol = definition(candidate, units, nodes, sections, symbols)
            if symbol and symbol.name == name:
                matches.append(symbol)
    return matches[0] if len(matches) == 1 else None
