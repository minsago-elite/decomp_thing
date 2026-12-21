"""Fixed-width ELF64 metadata and isolated file-byte projections."""

from dataclasses import dataclass
from struct import Struct

from .canonical import canonical, digest, off, require
from .reconcile import union

EH = Struct("<16sHHIQQQIHHHHHH")
PH = Struct("<IIQQQQQQ")
SH = Struct("<IIQQQQIIQQ")
SYM = Struct("<IBBHQQ")
DYN = Struct("<qQ")


class ProjectedBytes:
    """Store only authorized intervals. Record every successful read."""

    def __init__(self, length, intervals):
        self.length = length
        self.intervals = tuple(intervals)
        self.access = []
        previous = 0
        for start, data in self.intervals:
            require(previous <= start < start + len(data) <= length, "invalid machine byte geometry")
            previous = start + len(data)

    @classmethod
    def from_bytes(cls, data, bounds):
        require(all(type(a) is int and type(b) is int and 0 <= a < b <= len(data)
                    for a, b in bounds), "invalid machine file span")
        require([list(row) for row in union(bounds)] == bounds, "invalid machine interval set")
        return cls(len(data), [(a, data[a:b]) for a, b in bounds])

    def read(self, start, size):
        require(0 <= start <= start + size <= self.length, "ELF span exceeds file")
        if size == 0:
            return b""
        for lower, payload in self.intervals:
            if lower <= start and start + size <= lower + len(payload):
                self.access.append((start, start + size))
                offset = start - lower
                return payload[offset:offset + size]
        raise ValueError("unauthorized-access")


@dataclass(frozen=True)
class Section:
    index: int
    name: bytes
    type: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entry_size: int

    @property
    def executable(self):
        return self.flags & 6 == 6


@dataclass(frozen=True)
class Load:
    index: int
    type: int
    flags: int
    offset: int
    address: int
    physical: int
    size: int
    memory: int
    alignment: int


@dataclass(frozen=True)
class Symbol:
    table: int
    index: int
    name: bytes
    kind: int
    binding: int
    visibility: int
    section: int
    address: int
    size: int

    def reference(self, file):
        return {"file": file, "table": self.table, "index": self.index}

    def extent(self, file):
        return {"symbol": self.reference(file), "section": self.section,
                "start": off(self.address), "end": off(self.address + self.size)}


def string_at(table, offset):
    require(0 <= offset < len(table), "invalid ELF string offset")
    end = table.find(b"\0", offset)
    require(end >= 0, "unterminated ELF string")
    return table[offset:end]


class Elf:
    """Decode only the supported ELF profile. All reads use the supplied view."""

    def __init__(self, view, file):
        self.view, self.file = view, file
        (ident, self.kind, machine, version, _entry, phoff, shoff, _flags,
         ehsize, phsize, phnum, shsize, shnum, shstr) = self.unpack(EH, 0)
        require(ident[:7] == b"\x7fELF\x02\x01\x01" and self.kind in (1, 2, 3)
                and machine == 62 and version == 1 and ehsize == EH.size
                and shsize == SH.size and 0 < shstr < shnum
                and (not phnum or phsize == PH.size), "unsupported ELF profile")
        self.headers = tuple(Load(i, *self.unpack(PH, phoff + i * phsize)) for i in range(phnum))
        section_headers = [self.unpack(SH, shoff + i * shsize) for i in range(shnum)]
        names = section_headers[shstr]
        require(names[1] == 3, "invalid ELF section name table")
        names = self.read(names[4], names[5])
        self.sections = tuple(Section(index, string_at(names, row[0]), *row[1:])
                              for index, row in enumerate(section_headers))
        self.loads = tuple(row for row in self.headers if row.type == 1)
        for segment in self.headers:
            require(segment.offset + segment.size <= view.length, "segment exceeds file")
            if segment.type == 1:
                require(segment.size <= segment.memory and segment.address + segment.memory < 1 << 64
                        and (segment.alignment <= 1 or
                             segment.alignment & (segment.alignment - 1) == 0 and
                             segment.offset % segment.alignment == segment.address % segment.alignment),
                        "invalid load geometry")
        for section in self.sections:
            require((section.type == 8 or section.offset + section.size <= view.length)
                    and section.address + section.size < 1 << 64, "invalid section geometry")

    @classmethod
    def full(cls, data, file):
        return cls(ProjectedBytes(len(data), [(0, data)]), file)

    def unpack(self, spec, offset):
        return spec.unpack(self.read(offset, spec.size))

    def read(self, start, length):
        return self.view.read(start, length)

    def section_data(self, section):
        require(section.type != 8, "NOBITS section")
        return self.read(section.offset, section.size)

    def named(self, name):
        rows = [section for section in self.sections if section.name == name]
        require(len(rows) <= 1, "ambiguous section name")
        return rows[0] if rows else None

    def header_rows(self):
        return [{"index": p.index, "type": p.type, "flags": p.flags, "fileOffset": off(p.offset),
                 "vaddr": off(p.address), "paddr": off(p.physical), "fileSize": off(p.size),
                 "memSize": off(p.memory), "alignment": off(p.alignment),
                 "fileSha256": digest(self.read(p.offset, p.size))} for p in self.headers]

    def section_rows(self, sections):
        return [{"file": self.file, "index": s.index, "name": s.name.hex(), "type": s.type,
                 "flags": off(s.flags), "vaddr": off(s.address), "fileOffset": off(s.offset),
                 "size": off(s.size), "sha256": None if s.type == 8 else digest(self.section_data(s))}
                for s in sections]

    def symbols(self, types=(2,)):
        for section in self.sections:
            if section.type not in types:
                continue
            require(section.entry_size == SYM.size and section.size % SYM.size == 0
                    and 0 < section.link < len(self.sections), "invalid ELF symbols")
            strings = self.sections[section.link]
            require(strings.type == 3, "invalid ELF symbol string table")
            strings = self.section_data(strings)
            for i, (name, info, other, shndx, va, size) in enumerate(
                    SYM.iter_unpack(self.section_data(section))):
                require(va + size < 1 << 64, "arithmetic-overflow")
                yield Symbol(section.index, i, string_at(strings, name), info & 15,
                             info >> 4, other & 3, shndx, va, size)

    def mapped(self, address, size, executable=False):
        end = address + size
        require(0 <= address < end < 1 << 64, "arithmetic-overflow")
        matches = [load for load in self.loads if load.memory and
                   address < load.address + load.memory and load.address < end]
        require(len(matches) == 1, "mapping-mismatch")
        load, = matches
        require(load.address <= address and end <= load.address + load.size
                and (not executable or load.flags & 5 == 5), "mapping-mismatch")
        offset = load.offset + address - load.address
        require(not any(peer != load and peer.size and offset < peer.offset + peer.size
                        and peer.offset < offset + size for peer in self.loads), "mapping-mismatch")
        return offset

    def relocations(self, targets=None):
        """Merge exact section/dynamic table aliases. Preserve uncertain tables."""
        tables = []
        for s in self.sections:
            if s.type not in (4, 9, 19):
                continue
            if targets is None and not s.flags & 2 or targets is not None and s.info not in targets:
                continue
            encoding = {4: "RELA", 9: "REL", 19: "packed"}[s.type]
            symbols = s.link if 0 < s.link < len(self.sections) and self.sections[s.link].type in (2, 11) else None
            tables.append((["section", s.index], encoding, s.offset, s.size,
                           s.info if targets is not None else None, symbols, s.entry_size))
        if targets is None:
            for p in self.headers:
                if p.type != 2:
                    continue
                require(p.size % DYN.size == 0, "invalid dynamic entries")
                tags = {}
                for key, value in DYN.iter_unpack(self.read(p.offset, p.size)):
                    if key == 0:
                        break
                    if key in {2, 7, 8, 9, 17, 18, 19, 20, 23, 35, 36, 37}:
                        require(key not in tags, "ambiguous dynamic relocation tags")
                        tags[key] = value
                for address_tag, size_tag, encoding, entry in (
                    (7, 8, "RELA", tags.get(9)), (17, 18, "REL", tags.get(19)),
                    (23, 2, {7: "RELA", 17: "REL"}.get(tags.get(20), "unknown"),
                     {7: 24, 17: 16}.get(tags.get(20))),
                    (36, 35, "packed", tags.get(37)),
                ):
                    if address_tag not in tags:
                        continue
                    size = tags.get(size_tag)
                    start = self.mapped(tags[address_tag], size) if size else None
                    if any(row[0][0] == "section" and row[1:4] == (encoding, start, size)
                           for row in tables):
                        continue
                    symbols = [s.index for s in self.sections if s.type == 11]
                    # The dynamic locator requires a file offset; verify one byte if length is missing.
                    locator_start = start if start is not None else self.mapped(tags[address_tag], 1)
                    tables.append((["dynamic", p.index, address_tag, off(locator_start)], encoding,
                                   start, size, None, symbols[0] if len(symbols) == 1 else None, entry))
        rows, unbounded = [], []
        for table, encoding, start, size, target, symbols, entry in tables:
            expected = {"RELA": 24, "REL": 16}.get(encoding)
            overlap = start is not None and any(
                other[0] != table and other[2] is not None
                and start < other[2] + other[3] and other[2] < start + size for other in tables)
            if expected is None or start is None or expected != entry or size % entry or overlap:
                unbounded.append({"file": self.file, "table": table, "encoding": encoding,
                                  "targetSection": target, "fileStart": None if start is None else off(start),
                                  "fileEnd": None if start is None else off(start + size)})
                continue
            spec = Struct("<QQq" if encoding == "RELA" else "<QQ")
            overflow = False
            for i, (offset, info, *addend) in enumerate(spec.iter_unpack(self.read(start, size))):
                kind = info & 0xffffffff
                width = 4 if kind in (2, 4) else None
                overflow |= offset + (width or 16) >= 1 << 64
                rows.append({"file": self.file, "table": table, "index": i, "kind": kind,
                             "encoding": encoding, "targetSection": target, "offset": off(offset),
                             "writeBytes": width,
                             "addend": addend[0] if addend else None, "symbolTable": symbols,
                             "symbolIndex": info >> 32, "effect": "dynamic" if target is None else "object"})
            if overflow:
                unbounded.append({"file": self.file, "table": table, "encoding": encoding,
                                  "targetSection": target, "fileStart": off(start), "fileEnd": off(start + size)})
        return sorted(rows, key=relocation_key), sorted(unbounded, key=relocation_key)


def relocation_key(row):
    return row["file"], canonical(row["table"]), row.get("index", -1)


def intersect_relocations(rows, start, end):
    result = []
    for row in rows:
        lower = int(row["offset"], 16)
        upper = lower + (row["writeBytes"] or 16)
        if upper >= 1 << 64 or lower < end and start < upper:
            result.append(row)
    return result


def overflowing_write(row):
    return int(row["offset"], 16) + (row["writeBytes"] or 16) >= 1 << 64
