"""The authored ``adjacent`` same-link fixture and its mutation hooks.

Reproduces the decision's A, B, C layout: A at 0x80 (extent [0x80,0x10b)), B at 0x160 and C at 0x180,
two calls in A at 0x100 and 0x105 and the exact D1, D2, M1 and M2 locators.
Adapted from candidate A (4e6473498cc3).
"""

import struct

from oracle.call_pairs.same_link_source.canonical import canonical

from . import elfbuild as B

A_START, A_SIZE, B_START, C_START = 0x80, 0x8b, 0x160, 0x180
TEXT_START, TEXT_END = 0x80, 0x200
DW_TAG_SUBPROGRAM, DW_TAG_CU, DW_TAG_CALL_SITE, DW_TAG_UNSPEC = 0x2E, 0x11, 0x48, 0x18
AT_RETURN_PC, AT_ORIGIN, AT_CALL_PC, AT_TAIL = 0x7D, 0x7F, 0x81, 0x82
AT_EXTERNAL, AT_NAME, AT_LOW_PC, AT_HIGH_PC, AT_DECL_LINE, AT_DECLARATION = 0x3F, 0x03, 0x11, 0x12, 0x3B, 0x3C
AT_TARGET = 0x83
UNCLASSIFIED = b"\x0f\x3f"


def a_text(call1=b"\xe8\x5b\x00\x00\x00", call2=b"\xe8\x76\x00\x00\x00"):
    return b"\x90" * 128 + call1 + call2 + b"\xc3"


def final_text(edits=None, a_bytes=None):
    text = bytearray(b"\xcc" * (TEXT_END - TEXT_START))
    text[0:A_SIZE] = a_bytes if a_bytes is not None else a_text()
    text[B_START - TEXT_START] = 0xC3
    text[B_START - TEXT_START + 1:C_START - TEXT_START] = b"\x90" * 31
    text[C_START - TEXT_START] = 0xC3
    for va, data in (edits or {}).items():
        text[va - TEXT_START:va - TEXT_START + len(data)] = data
    return bytes(text)


def default_sites():
    """D1 and D2: return-only typed sites under A with direct ref_addr origins B and C."""
    return [{"ret": 0x105, "origin": "B"}, {"ret": 0x10A, "origin": "C"}]


def site_attrs(spec, origins):
    attrs = []
    if spec.get("pc") is not None:
        attrs.append((AT_CALL_PC, B.DW["addr"], spec["pc"]))
    if spec.get("ret") is not None:
        attrs.append((AT_RETURN_PC, spec.get("ret_form", B.DW["addr"]), spec["ret"]))
    for attr in spec.get("extra", []):
        attrs.append(attr)
    if spec.get("tail"):
        attrs.append((AT_TAIL, B.DW["flag_present"], 1))
    if spec.get("origin") is not None:
        attrs.append((AT_ORIGIN, spec.get("origin_form", B.DW["ref_addr"]),
                      origins[spec["origin"]] if isinstance(spec["origin"], str) else spec["origin"]))
    return attrs


DW_TAG_LEXICAL = 0x0B
AT_ADDR_BASE = 0x73


def build_dwarf(sites, *, declaration=None, nonexternal=(), addr_table=None, bad_unit_after=False,
                companion_name=b"b"):
    """Build the two CUs with real DIEs at the decision's offsets."""
    dw = B.Dwarf()
    cu_a = [(AT_NAME, B.DW["string"], b"a"), (0x13, B.DW["data1"], 29)]
    if addr_table is not None:
        cu_a.append((AT_ADDR_BASE, B.DW["sec_offset"], 8))
    origins = {"B": 0x90, "C": 0xA0}

    def function(name_offset, start, size, line, external=True, children=()):
        attrs = [(AT_NAME, B.DW["strp"], name_offset), (AT_LOW_PC, B.DW["addr"], start),
                 (AT_HIGH_PC, B.DW["data1"], size), (AT_DECL_LINE, B.DW["data2"], line)]
        if external:
            attrs.insert(0, (AT_EXTERNAL, B.DW["flag_present"], 1))
        return B.Die(DW_TAG_SUBPROGRAM, attrs, children)

    sites_by_index, direct = [], []
    for index, spec in enumerate(sites):
        site = B.Die(DW_TAG_CALL_SITE, site_attrs(spec, origins))
        direct.append(site)
        if index == 1 and sites == default_sites() and addr_table is None:
            site.pad_to = 0x30
        if spec.get("wrap") == "lexical":
            site = B.Die(DW_TAG_LEXICAL, [], [site])
        sites_by_index.append(site)
    caller = function(0, A_START, A_SIZE, 3, children=sites_by_index)
    caller_children = [caller]
    if declaration is not None:
        decl = B.Die(DW_TAG_SUBPROGRAM, [(AT_EXTERNAL, B.DW["flag_present"], 1),
                                        (AT_DECLARATION, B.DW["flag_present"], 1),
                                        (AT_NAME, B.DW["string"], declaration)])
        caller_children.append(decl)
    dw.unit(B.Die(DW_TAG_CU, cu_a, caller_children), size=0x80)

    cu_b = [(AT_NAME, B.DW["string"], companion_name), (0x13, B.DW["data1"], 29)]
    dw.unit(B.Die(DW_TAG_CU, cu_b, [function(2, B_START, 1, 1, "B" not in nonexternal),
                                    function(4, C_START, 1, 1, "C" not in nonexternal)]))
    if bad_unit_after:
        dw.unit(B.Die(DW_TAG_CU, cu_b))
    info, abbrev = dw.build()
    if declaration is not None:
        for site, spec in zip(direct, sites, strict=True):
            if spec.get("origin") == "B":
                site.attrs = [(AT_ORIGIN, B.DW["ref4"], decl.offset) if attr[0] == AT_ORIGIN else attr
                              for attr in site.attrs]
        info, abbrev = dw.build()
    if bad_unit_after:
        first = int.from_bytes(info[0:4], "little") + 4
        first += int.from_bytes(info[first:first + 4], "little") + 4
        info = info[:first + 4] + (9).to_bytes(2, "little") + info[first + 6:]
    return info, abbrev, b"A\x00B\x00C\x00"


def addr_section(values):
    return struct.pack("<IHBB", 4 + 8 * len(values), 5, 8, 0) + b"".join(v.to_bytes(8, "little")
                                                                           for v in values)


def build(sites=None, obj_relocs=None, extra_obj_relocs=(), dyn_relocs=None, packed_dyn=False, text_edits=None,
          a_bytes=None, omit_listing_offsets=(), named_caller="A", dwarf_kwargs=None, strip_edits=None,
          obj_a_bytes=None, listing_text_overrides=None, extra_symbols=(), symbol_flags=None, map_dup=False,
          map_size=None, image_bias=0, possible=False, overlapping_load=False, selected_geometry=False,
          split_contribution=False, failed_possible=False, assembler_align=False, residual_load=None):
    """Return ``(files, meta)`` for the adjacent fixture; *files* maps artifact path to bytes."""
    sites = default_sites() if sites is None else sites
    if possible:
        ending = b"\x0f" if failed_possible else b"\xc3"
        a_bytes = b"\x90" * 0x85 + UNCLASSIFIED + b"\x90" * 3 + ending
        obj_a_bytes = a_bytes
        obj_relocs = [] if obj_relocs is None else obj_relocs
    text = final_text(text_edits, a_bytes)
    # --- object files
    a_obj = obj_a_bytes if obj_a_bytes is not None else a_text(b"\xe8" + bytes(4), b"\xe8" + bytes(4))
    caller_syms = B.SymTab()
    caller_syms.add("A", 0, 0x84 if split_contribution else A_SIZE, 2)
    caller_syms.add("B", 0, 0, 0, kind=0)
    caller_syms.add("C", 0, 0, 0, kind=0)
    for name, value, size, shndx in extra_symbols:
        caller_syms.add(name, value, size, shndx)
    rel_rows = [(0x81, 4, 2, -4), (0x86, 4, 3, -4)] if obj_relocs is None else obj_relocs
    rel_rows = list(rel_rows) + list(extra_obj_relocs)
    caller = B.Elf(1)
    caller.add(b".strtab", 3, 0, caller_syms.names)
    caller.add(b".text", 1, 6, a_obj[:0x84] if split_contribution else a_obj, align=16)
    caller.add(b".rela.text", 4, 0x40, B.rela(rel_rows), link=4, info=2, align=8, entsize=24)
    caller.add(b".symtab", 2, 0, caller_syms.symtab(), link=1, info=1, align=8, entsize=24)
    if split_contribution:
        next_section = caller.add(b".text.verified", 1, 6, a_obj[0x85:])
    callee_syms = B.SymTab()
    callee_syms.add("B", 0, 1, 2)
    callee_syms.add("C", 0x20, 1, 2)
    callee_text = b"\xc3" + b"\x90" * 31 + b"\xc3"
    callees = B.Elf(1)
    callees.add(b".strtab", 3, 0, callee_syms.names)
    callees.add(b".text", 1, 6, callee_text, align=16)
    callees.add(b".symtab", 2, 0, callee_syms.symtab(), link=1, info=1, align=8, entsize=24)
    # --- rich and stripped images
    info, abbrev, strs = build_dwarf(sites, **(dwarf_kwargs or {}))
    syms = B.SymTab()
    flags = symbol_flags or {}
    syms.add("A", A_START, A_SIZE, 3, other=flags.get("A", 0))
    syms.add("B", B_START, 1, 3)
    syms.add("C", C_START, 1, 3)
    for name, value, size, shndx in extra_symbols:
        syms.add(name, value, size, shndx)
    rich = B.Elf(2)
    text_file_offset = 0x180 if selected_geometry else TEXT_START
    rich.add(b".debug_info", 1, 0, info, align=1)
    rich.add(b".debug_abbrev", 1, 0, abbrev, align=1)
    text_idx = rich.add(b".text", 1, 6, text, addr=TEXT_START + image_bias, offset=text_file_offset, align=16)
    if (dwarf_kwargs or {}).get("addr_table") is not None:
        rich.add(b".debug_addr", 1, 0, addr_section(dwarf_kwargs["addr_table"]), align=1)
    rich.add(b".debug_str", 1, 0x30, strs)
    load_end = TEXT_END

    def add_dynamic(elf):
        nonlocal load_end
        if dyn_relocs is None and not packed_dyn:
            return
        dyn_off, rela_off = 0x200, 0x240
        rela_rows = B.rela(dyn_relocs or [])
        dynamic = b""
        if dyn_relocs is not None:
            dynamic += struct.pack("<qQ", 7, rela_off + image_bias) + struct.pack("<qQ", 8, len(rela_rows))
            dynamic += struct.pack("<qQ", 9, 24)
        if packed_dyn:
            dynamic += struct.pack("<qQ", 36, rela_off + image_bias) + struct.pack("<qQ", 35, 8)
            dynamic += struct.pack("<qQ", 37, 8)
        dynamic += struct.pack("<qQ", 0, 0)
        elf.add(b".dynamic", 6, 3, dynamic, addr=dyn_off + image_bias, offset=dyn_off, align=8, entsize=16)
        if dyn_relocs is not None:
            elf.add(b".rela.dyn", 4, 2, rela_rows, addr=rela_off + image_bias, offset=rela_off, align=8, entsize=24)
        else:
            elf.add(b".relr.dyn", 19, 2, b"\x01" * 8, addr=rela_off + image_bias, offset=rela_off, align=8,
                    entsize=8)
        load_end = 0x400
        elf.phoff = 0x300
        elf.phdr(2, 6, dyn_off, dyn_off + image_bias, len(dynamic), len(dynamic), 8)

    def add_overlapping_load(elf):
        nonlocal load_end
        if overlapping_load or residual_load is not None:
            load_end = 0x400
            elf.phoff = 0x300
            offset, address, size, memory = residual_load or (0x202, 0x102, 1, 1)
            elf.phdr(1, 5, offset, address, size, memory, 1)

    def add_image_loads(elf):
        if selected_geometry:
            assert dyn_relocs is None and not packed_dyn and not overlapping_load and image_bias == 0
            elf.phdr(1, 4, 0, 0, 0x80, 0x80, 1)
            elf.phdr(1, 5, text_file_offset, TEXT_START, len(text), len(text), 1)
        else:
            elf.phdrs.insert(0, (1, 5, 0, image_bias, image_bias, load_end, load_end, 0x1000))

    add_dynamic(rich)
    add_overlapping_load(rich)
    add_image_loads(rich)
    sym_idx = rich.add(b".symtab", 2, 0, syms.symtab(), link=len(rich.sections) + 1, info=1, align=8, entsize=24)
    rich.add(b".strtab", 3, 0, syms.names)
    rich_bytes = rich.build(entry=TEXT_START)
    stripped = B.Elf(2)
    stripped.add(b".text", 1, 6, text, addr=TEXT_START + image_bias, offset=text_file_offset, align=16)
    add_dynamic(stripped)
    add_overlapping_load(stripped)
    add_image_loads(stripped)
    stripped_bytes = stripped.build(entry=TEXT_START)
    if strip_edits:
        buf = bytearray(stripped_bytes)
        for va, data in strip_edits.items():
            buf[va:va + len(data)] = data
        stripped_bytes = bytes(buf)
    # --- assembly, listing, map
    asm_lines = [b"\t.text", b"\t.globl A", b"A:", b"\t.fill 128,1,0x90", b"\tcall B@PLT", b"\tcall C@PLT", b"\tret"]
    rows = [(1, None, None, "\t.text"), (2, None, None, "\t.globl A"), (3, None, None, "A:")]
    omitted = set(omit_listing_offsets)
    if possible:
        encoded = int.from_bytes(UNCLASSIFIED, "little")
        segments = [(0, 0x84 if split_contribution else 0x85,
                     f"\t.fill {132 if split_contribution else 133},1,0x90"), (0x85, 0x87, f"\t.value 0x{encoded:04x}"),
                    (0x87, 0x8a, "\t.fill 3,1,0x90"),
                    (0x8a, 0x8b, "\t.byte 0x0f" if failed_possible else "\tret")]
    else:
        segments = [(0, 0x80, "\t.fill 128,1,0x90"), (0x80, 0x85, (listing_text_overrides or {}).get(5, "\tcall B@PLT")),
                    (0x85, 0x8a, (listing_text_overrides or {}).get(6, "\tcall C@PLT")), (0x8a, 0x8b, "\tret")]
    source_lines = asm_lines[:3]
    line = 4
    for lo, hi, text_ in segments:
        if split_contribution and lo == 0x85:
            directive = "\t.section .text.verified"
            source_lines.append(directive.encode())
            rows.append((line, None, None, directive))
            line += 1
        source_lines.append(text_.encode())
        run = []
        for index in list(range(lo, hi)) + [None]:
            if index is not None and index not in omitted:
                run.append(index)
                continue
            if run:
                start = run[0] - 0x85 if split_contribution and lo >= 0x85 else run[0]
                rows.append((line, start, a_obj[run[0]:run[-1] + 1], text_))
            run = []
        line += 1
    caller_s = b"\n".join(source_lines) + b"\n"
    caller_lst = B.listing(rows)
    fill = "\t.p2align 5, 0x90" if assembler_align else "\t.fill 31,1,0x90"
    callees_s = ("\t.text\n\t.globl B\nB:\n\tret\n" + fill + "\n\t.globl C\nC:\n\tret\n").encode()
    callees_lst = B.listing([(1, None, None, "\t.text"), (2, None, None, "\t.globl B"), (3, None, None, "B:"),
                             (4, 0, b"\xc3", "\tret"), (5, 1, b"\x90" * 31, fill),
                             (6, None, None, "\t.globl C"), (7, None, None, "C:"), (8, 0x20, b"\xc3", "\tret")],
                            header="GAS LISTING callees.s \t\t\tpage 1")
    map_lines = ["Archive member included to satisfy reference by file (symbol)", "", "Discarded input sections",
                 "Memory Configuration", "", "Name             Origin             Length             Attributes",
                 "*default*        0x0000000000000000 0xffffffffffffffff", "", "LOAD caller.o", "LOAD callees.o",
                 "Linker script and memory map", "",
                 ".text           0x%016x      0x%x" % (TEXT_START + image_bias, TEXT_END - TEXT_START),
                 " .text          0x%016x       0x%x caller.o" %
                 (TEXT_START + image_bias, 0x84 if split_contribution else map_size or A_SIZE),
                 " .text          0x%016x       0x21 callees.o" % (B_START + image_bias)]
    if map_dup:
        map_lines.append(map_lines[13])
    if split_contribution:
        map_lines.append(" .text.verified 0x0000000000000105       0x6 caller.o")
    # The LOAD lines precede the memory map line; keep the contribution lines on map lines 14 and 15.
    map_text = ("\n".join(map_lines) + "\n").encode()
    files = {"rich": rich_bytes, "stripped": stripped_bytes, "caller.o": caller.build(), "callees.o": callees.build(),
             "caller.lst": caller_lst, "caller.s": caller_s, "callees.lst": callees_lst, "callees.s": callees_s,
             "link.map": map_text}
    if possible:
        files["unclassified.json"] = canonical({
            "schemaVersion": 1, "profile": "authored-unclassified-x86-64",
            "windows": [
                ["a/fixture/caller.o", next_section if split_contribution else 2,
                 0 if split_contribution else 0x85, UNCLASSIFIED.hex()],
                ["a/fixture/rich", 3, 0x105, UNCLASSIFIED.hex()],
            ],
        })
    meta = {"text_index": text_idx, "symtab_index": sym_idx, "named_caller": named_caller,
            "info": info, "abbrev": abbrev}
    return files, meta
