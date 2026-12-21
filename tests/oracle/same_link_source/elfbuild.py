"""Authored ELF64, DWARF 5, GAS listing and BFD map writers for the same-link fixtures.

Everything here is hand-assembled bytes. No compiler, assembler or linker is run.
Adapted from the authored fixture builder in candidate A (4e6473498cc3).
"""

import struct


class Elf:
    """A small ELF64 little-endian x86-64 writer with explicit section placement."""

    def __init__(self, etype):
        self.etype = etype
        self.sections = [dict(name=b"", type=0, flags=0, addr=0, offset=0, data=b"", link=0, info=0, align=0,
                              entsize=0, fixed=True)]
        self.phdrs = []
        self.phoff = None

    def add(self, name, stype, flags, data=b"", addr=0, offset=None, link=0, info=0, align=1, entsize=0, size=None):
        self.sections.append(dict(name=name, type=stype, flags=flags, addr=addr, offset=offset, data=data,
                                  link=link, info=info, align=align, entsize=entsize, fixed=offset is not None,
                                  size=size))
        return len(self.sections) - 1

    def phdr(self, ptype, flags, offset, vaddr, filesz, memsz, align=0x1000):
        self.phdrs.append((ptype, flags, offset, vaddr, vaddr, filesz, memsz, align))

    def build(self, entry=0):
        shstr = b"\x00"
        name_offsets = []
        for sec in self.sections:
            if not sec["name"]:
                name_offsets.append(0)
                continue
            name_offsets.append(len(shstr))
            shstr += sec["name"] + b"\x00"
        shstr_index = len(self.sections)
        shstr_name = len(shstr)
        shstr += b".shstrtab\x00"
        sections = self.sections + [dict(name=b".shstrtab", type=3, flags=0, addr=0, offset=None, data=shstr,
                                         link=0, info=0, align=1, entsize=0, fixed=False)]
        name_offsets.append(shstr_name)
        phoff = 64 if self.phoff is None else self.phoff
        body_end = phoff + 56 * len(self.phdrs)
        for sec in sections:
            if sec["fixed"]:
                body_end = max(body_end, sec["offset"] + (len(sec["data"]) if sec["type"] != 8 else 0))
        buf = bytearray(body_end)
        cursor = body_end
        for sec in sections[1:]:
            if sec["offset"] is None:
                align = max(1, sec["align"])
                cursor = (cursor + align - 1) // align * align
                sec["offset"] = cursor
                cursor += len(sec["data"]) if sec["type"] != 8 else 0
        total = max(cursor, body_end)
        total = (total + 7) // 8 * 8
        buf = bytearray(total)
        for sec in sections[1:]:
            if sec["type"] != 8:
                buf[sec["offset"]:sec["offset"] + len(sec["data"])] = sec["data"]
        shoff = len(buf)
        for index, sec in enumerate(sections):
            size = sec.get("size")
            if size is None:
                size = len(sec["data"])
            buf += struct.pack("<IIQQQQIIQQ", name_offsets[index], sec["type"], sec["flags"], sec["addr"],
                               sec["offset"] if index else 0, size, sec["link"], sec["info"], sec["align"],
                               sec["entsize"])
        header = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9))
        header += struct.pack("<HHIQQQIHHHHHH", self.etype, 62, 1, entry, phoff if self.phdrs else 0, shoff, 0, 64,
                              56, len(self.phdrs), 64, len(sections), shstr_index)
        buf[0:64] = header
        for index, ph in enumerate(self.phdrs):
            ptype, flags, offset, vaddr, paddr, filesz, memsz, align = ph
            buf[phoff + 56 * index:phoff + 56 * (index + 1)] = struct.pack("<IIQQQQQQ", ptype, flags, offset, vaddr, paddr,
                                                                    filesz, memsz, align)
        return bytes(buf)


class SymTab:
    def __init__(self):
        self.names = b"\x00"
        self.rows = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]

    def add(self, name, value, size, shndx, bind=1, kind=2, other=0):
        offset = len(self.names)
        self.names += name.encode() + b"\x00"
        self.rows.append(struct.pack("<IBBHQQ", offset, (bind << 4) | kind, other, shndx, value, size))
        return len(self.rows) - 1

    def symtab(self):
        return b"".join(self.rows)


def rela(rows):
    return b"".join(struct.pack("<QQq", off, (sym << 32) | kind, addend) for off, kind, sym, addend in rows)


# --- DWARF 5 writer -----------------------------------------------------------------------

DW = dict(addr=0x01, data1=0x0B, data2=0x05, data4=0x06, data8=0x07, flag_present=0x19, ref_addr=0x10, ref4=0x13,
          string=0x08, strp=0x0E, sec_offset=0x17, implicit_const=0x21, addrx1=0x29, exprloc=0x18, udata=0x0F,
          flag=0x0C, ref1=0x11, ref2=0x12, ref8=0x14, ref_udata=0x15, addrx=0x1B, indirect=0x16, block1=0x0A,
          sdata=0x0D, data16=0x1E, line_strp=0x1F)


def uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def sleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        done = (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40)
        out.append(byte if done else byte | 0x80)
        if done:
            return bytes(out)


def encode_value(form, value, addr_size=8):
    if form == DW["addr"]:
        return value.to_bytes(addr_size, "little")
    if form in (DW["data1"], DW["ref1"], DW["flag"], DW["addrx1"]):
        return value.to_bytes(1, "little")
    if form in (DW["data2"], DW["ref2"]):
        return value.to_bytes(2, "little")
    if form in (DW["data4"], DW["ref4"], DW["ref_addr"], DW["strp"], DW["sec_offset"], DW["line_strp"]):
        return value.to_bytes(4, "little")
    if form in (DW["data8"], DW["ref8"]):
        return value.to_bytes(8, "little")
    if form in (DW["udata"], DW["ref_udata"], DW["addrx"]):
        return uleb(value)
    if form == DW["sdata"]:
        return sleb(value)
    if form in (DW["flag_present"], DW["implicit_const"]):
        return b""
    if form == DW["string"]:
        return value + b"\x00"
    if form == DW["exprloc"]:
        return uleb(len(value)) + value
    if form == DW["block1"]:
        return bytes([len(value)]) + value
    if form == DW["data16"]:
        return value
    raise ValueError(form)


class Die:
    def __init__(self, tag, attrs=(), children=(), pad_to=None):
        self.tag, self.attrs, self.children = tag, list(attrs), list(children)
        self.pad_to = pad_to
        self.offset = None
        self.code = None


class Dwarf:
    """Write one or more DWARF 5 units. Attribute tuples are ``(code, form, value[, const])``."""

    def __init__(self):
        self.abbrevs = {}
        self.units = []

    def abbrev_for(self, die):
        signature = (die.tag, bool(die.children),
                     tuple((a[0], a[1], a[3] if a[1] == DW["implicit_const"] else None) for a in die.attrs))
        if signature not in self.abbrevs:
            self.abbrevs[signature] = len(self.abbrevs) + 1
        return self.abbrevs[signature]

    def unit(self, root, size=None, version=5, addr_size=8, unit_type=1):
        self.units.append((root, size, version, addr_size, unit_type))

    def build(self):
        info = bytearray()
        for root, size, version, addr_size, unit_type in self.units:
            start = len(info)
            body = bytearray()
            header = struct.pack("<HBB", version, unit_type, addr_size) + (0).to_bytes(4, "little") if version >= 5 \
                else struct.pack("<H", version) + (0).to_bytes(4, "little") + bytes([addr_size])
            base = start + 4 + len(header)

            def emit(die):
                if die.pad_to is not None:
                    padding = die.pad_to - (base + len(body))
                    if padding < 0:
                        raise ValueError("DIE exceeds requested offset")
                    body.extend(uleb(self.abbrev_for(Die(0x18))) * padding)
                die.offset = base + len(body)
                code = self.abbrev_for(die)
                die.code = code
                body.extend(uleb(code))
                for attr in die.attrs:
                    body.extend(encode_value(attr[1], attr[2], addr_size))
                for child in die.children:
                    emit(child)
                if die.children:
                    if die is root and size is not None:
                        padding = start + size - (base + len(body) + 1)
                        if padding < 0:
                            raise ValueError("unit larger than requested size")
                        filler = uleb(self.abbrev_for(Die(0x18)))
                        if len(filler) != 1:
                            raise ValueError("fixture padding requires a one-byte abbreviation code")
                        body.extend(filler * padding)
                    body.append(0)
            emit(root)
            if size is not None and base + len(body) != start + size:
                raise ValueError("fixed-size unit must contain children")
            length = len(header) + len(body)
            info.extend(length.to_bytes(4, "little") + header + body)
        abbrev = bytearray()
        for signature, code in sorted(self.abbrevs.items(), key=lambda kv: kv[1]):
            tag, children, attrs = signature
            abbrev.extend(uleb(code) + uleb(tag) + bytes([1 if children else 0]))
            for attr, form, const in attrs:
                abbrev.extend(uleb(attr) + uleb(form))
                if form == DW["implicit_const"]:
                    abbrev.extend(sleb(const))
            abbrev.extend(b"\x00\x00")
        abbrev.append(0)
        return bytes(info), bytes(abbrev)


def listing(rows, header="GAS LISTING caller.s \t\t\tpage 1"):
    """Render a GAS ``-al`` style listing from ``(line, offset, bytes, text)`` rows (offset/bytes may be None)."""
    out = [header, "", ""]
    for line, offset, data, text in rows:
        if data is None:
            out.append("%4d              \t%s" % (line, text))
            continue
        chunk = data[:4]
        out.append("%4d %04x %-8s \t%s" % (line, offset, chunk.hex().upper(), text))
        rest = data[4:]
        while rest:
            out.append("%4d      %s" % (line, rest[:4].hex().upper()))
            rest = rest[4:]
    return ("\n".join(out) + "\n").encode()
