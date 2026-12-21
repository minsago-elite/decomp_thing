"""Hand-encoded ELF metadata and debug records for parser controls."""

from struct import pack

from oracle.call_pairs.same_link_source.dwarf import A, F, T
from oracle.call_pairs.same_link_source.elf import EH, SH


def leb(n):
    result = bytearray()
    while n >= 128:
        result.append((n & 127) | 128)
        n >>= 7
    result.append(n)
    return bytes(result)


def abbrev(code, tag, children, fields):
    return b"".join([leb(code), leb(T(tag)), bytes([children]), *(
        leb(A(attribute)) + leb(F(form)) for attribute, form in fields), b"\0\0"])


def typed_elf(*, unresolved=False, unsupported_unit=False, parent_tag="subprogram", tail=0, origin=True):
    # One CU, one emitting subprogram and one site. The site has an unresolvable
    # origin whose raw reference is present. None of these bytes came from GCC or Clang.
    abbrevs = b"".join((
        abbrev(1, "compile_unit", 1, [("name", "string"), ("addr_base", "sec_offset")]),
        abbrev(2, parent_tag, 1, [("name", "string"), ("external", "flag_present"),
                                  ("low_pc", "addr"), ("high_pc", "data4")]),
        abbrev(3, "call_site", 0, [("call_return_pc", "addrx1" if unresolved else "addr"),
                                  *([("call_origin", "ref4")] if origin else []), ("call_tail_call", "flag")]),
        b"\0",
    ))
    cu = b"\x01caller.c\0" + pack("<I", 8)
    parent = b"\x02caller\0" + pack("<QI", 0x80, 0x8b)
    following = b"\x03\xff" if unresolved else b"\x03" + pack("<Q", 0x105)
    site = following + (pack("<I", 0xffff) if origin else b"") + bytes([tail])
    payload = pack("<HBBI", 4 if unsupported_unit else 5, 1, 8, 0) + cu + parent + site + b"\0\0"
    debug_info = pack("<I", len(payload)) + payload
    names = b"\0.debug_info\0.shstrtab\0.debug_abbrev\0.debug_addr\0"
    sections = [("", b"", 0, 0), (".debug_info", debug_info, 1, 0x80),
                (".shstrtab", names, 3, 0x140), (".debug_abbrev", abbrevs, 1, 0x180),
                (".debug_addr", pack("<IHBBQ", 12, 5, 8, 0, 0x105), 1, 0x220)]
    shoff = 0x300
    image = bytearray(shoff + SH.size * len(sections))
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    EH.pack_into(image, 0, ident, 2, 62, 1, 0, 0, shoff, 0, EH.size, 0, 0, SH.size, len(sections), 2)
    for i, (name, data, kind, file_offset) in enumerate(sections):
        index = names.index(name.encode() + b"\0")
        SH.pack_into(image, shoff + i * SH.size, index, kind, 0, 0, file_offset, len(data), 0, 0, 1, 0)
        image[file_offset:file_offset + len(data)] = data
    return bytes(image)
