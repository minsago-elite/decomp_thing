"""Independent pyelftools ELF view adapted from candidate A (4e6473498cc3)."""

from collections import Counter
from io import BytesIO, RawIOBase

from elftools.elf.elffile import ELFFile
from elftools.elf.enums import (
    ENUM_D_TAG, ENUM_P_TYPE_BASE, ENUM_SH_TYPE_AMD64, ENUM_SH_TYPE_BASE,
    ENUM_ST_INFO_BIND, ENUM_ST_INFO_TYPE, ENUM_ST_SHNDX, ENUM_ST_VISIBILITY,
)

from .canonical import off, require
from .elf import Elf, Load, ProjectedBytes, Section, Symbol, relocation_key


class _Stream(RawIOBase):
    """A seekable input whose actual reads retain the projection's permission checks."""

    def __init__(self, view):
        self.view = view
        self.position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        base = {0: 0, 1: self.position, 2: self.view.length}[whence]
        require(base + offset >= 0, "invalid ELF seek")
        self.position = base + offset
        return self.position

    def read(self, size=-1):
        if self.position >= self.view.length:
            return b""
        available = self.view.length - self.position
        count = available if size < 0 else min(available, size)
        result = self.view.read(self.position, count)
        self.position += len(result)
        return result


def _number(values, value):
    return value if isinstance(value, int) else values[value]


def _name(data, offset):
    end = data.find(b"\0", offset)
    require(0 <= offset < len(data) and end >= offset, "invalid ELF string")
    return data[offset:end]


class ReconstructionElf:
    # These methods return canonical rows from metadata and bytes already read.
    header_rows = Elf.header_rows
    section_rows = Elf.section_rows

    def __init__(self, view, file):
        self.view, self.file = view, file
        reader = self.reader = ELFFile(_Stream(view))
        require(reader.elfclass == 64 and reader.little_endian and reader["e_machine"] == "EM_X86_64"
                and reader["e_version"] == "EV_CURRENT" and reader["e_ehsize"] == 64
                and reader["e_shentsize"] == 64 and (not reader["e_phnum"] or reader["e_phentsize"] == 56),
                "unsupported ELF profile")
        self.kind = {"ET_REL": 1, "ET_EXEC": 2, "ET_DYN": 3}[reader["e_type"]]
        section_count = reader["e_shnum"]
        string_index = reader["e_shstrndx"]
        require(isinstance(string_index, int) and 0 < string_index < section_count, "invalid ELF section names")
        names_header = reader._get_section_header(string_index)
        require(names_header["sh_type"] == "SHT_STRTAB", "invalid ELF section name table")
        names = self.read(names_header["sh_offset"], names_header["sh_size"])
        self.sections = []
        types = ENUM_SH_TYPE_BASE | ENUM_SH_TYPE_AMD64
        for index in range(section_count):
            row = reader._get_section_header(index)
            kind = _number(types, row["sh_type"])
            offset, address, size = row["sh_offset"], row["sh_addr"], row["sh_size"]
            require(address + size <= 0xffffffffffffffff and
                    (kind == 8 or offset + size <= view.length), "invalid section geometry")
            self.sections.append(Section(index, _name(names, row["sh_name"]), kind, row["sh_flags"],
                                         address, offset, size, row["sh_link"], row["sh_info"],
                                         row["sh_addralign"], row["sh_entsize"]))
        self.headers = []
        for index in range(reader["e_phnum"]):
            row = reader._get_segment_header(index)
            kind = _number(ENUM_P_TYPE_BASE, row["p_type"])
            address, offset, size = row["p_vaddr"], row["p_offset"], row["p_filesz"]
            memory, align = row["p_memsz"], row["p_align"]
            require(offset + size <= view.length, "segment exceeds file")
            if kind == 1:
                require(memory >= size and address + memory <= 0xffffffffffffffff
                        and (align < 2 or align.bit_count() == 1 and (address - offset) % align == 0),
                        "invalid load geometry")
            self.headers.append(Load(index, kind, row["p_flags"], offset, address, row["p_paddr"], size,
                                     memory, align))
        self.loads = tuple(row for row in self.headers if row.type == 1)

    @classmethod
    def full(cls, data, file):
        return cls(ProjectedBytes(len(data), [(0, data)]), file)

    def read(self, offset, size):
        return self.view.read(offset, size)

    def section_data(self, section):
        return b"" if section.type == 8 else self.read(section.offset, section.size)

    def named(self, name):
        choices = [section for section in self.sections if section.name == name]
        require(len(choices) <= 1, "ambiguous ELF section name")
        return next(iter(choices), None)

    def symbols(self, types=(2,)):
        schema = self.reader.structs.Elf_Sym
        for table in self.sections:
            if table.type not in types:
                continue
            width = schema.sizeof()
            require(table.entry_size == width and table.size % width == 0
                    and 0 < table.link < len(self.sections), "invalid ELF symbols")
            strings = self.sections[table.link]
            require(strings.type == 3, "invalid ELF symbol string table")
            names = self.section_data(strings)
            stream = BytesIO(self.section_data(table))
            for index in range(table.size // width):
                row = schema.parse_stream(stream)
                address, size = row["st_value"], row["st_size"]
                require(address + size <= 0xffffffffffffffff, "arithmetic-overflow")
                yield Symbol(table.index, index, _name(names, row["st_name"]),
                             _number(ENUM_ST_INFO_TYPE, row["st_info"]["type"]),
                             _number(ENUM_ST_INFO_BIND, row["st_info"]["bind"]),
                             _number(ENUM_ST_VISIBILITY, row["st_other"]["visibility"]),
                             _number(ENUM_ST_SHNDX, row["st_shndx"]), address, size)

    def mapped(self, address, size, executable=False):
        require(0 < size <= 0xffffffffffffffff - address and address >= 0, "arithmetic-overflow")
        lower_loads = [load for load in self.loads if load.memory
                       and load.address - size < address < load.address + load.memory]
        require(len(lower_loads) == 1, "mapping-mismatch")
        owner, = lower_loads
        delta = address - owner.address
        require(0 <= delta <= owner.size - size
                and (not executable or owner.flags & 1 and owner.flags & 4), "mapping-mismatch")
        file_start = owner.offset + delta
        busy = sum(load.size > 0 and load.offset - size < file_start < load.offset + load.size
                   for load in self.loads)
        require(busy == 1, "mapping-mismatch")
        return file_start

    def _dynamic_tables(self, sections):
        schema = self.reader.structs.Elf_Dyn
        for segment in self.headers:
            if segment.type != 2:
                continue
            width = schema.sizeof()
            require(segment.size % width == 0, "invalid dynamic entries")
            stream = BytesIO(self.read(segment.offset, segment.size))
            tags = {}
            for _ in range(segment.size // width):
                row = schema.parse_stream(stream)
                key = _number(ENUM_D_TAG, row["d_tag"])
                if not key:
                    break
                if key in (2, 7, 8, 9, 17, 18, 19, 20, 23, 35, 36, 37):
                    require(key not in tags, "ambiguous dynamic relocation tags")
                    tags[key] = row["d_val"]
            encodings = {7: "RELA", 17: "REL"}
            plans = {7: ("RELA", 8, tags.get(9)), 17: ("REL", 18, tags.get(19)),
                     23: (encodings.get(tags.get(20), "unknown"), 2, {7: 24, 17: 16}.get(tags.get(20))),
                     36: ("packed", 35, tags.get(37))}
            dyn_symbols = [row.index for row in self.sections if row.type == 11]
            for key in plans.keys() & tags.keys():
                encoding, size_tag, entry = plans[key]
                size = tags.get(size_tag)
                base = self.mapped(tags[key], size or 1)
                if any((encoding, base, size) == row[1:4] for row in sections):
                    continue
                yield (["dynamic", segment.index, key, off(base)], encoding, base if size else None, size,
                       None, dyn_symbols[0] if len(dyn_symbols) == 1 else None, entry)

    def relocations(self, targets=None):
        kinds = {4: "RELA", 9: "REL", 19: "packed"}
        sections = []
        for section in self.sections:
            if section.type not in kinds:
                continue
            target = section.info if targets is not None else None
            if targets is None and section.flags & 2 == 0 or targets is not None and target not in targets:
                continue
            symtab = section.link
            if not 0 < symtab < len(self.sections) or self.sections[symtab].type not in (2, 11):
                symtab = None
            sections.append((["section", section.index], kinds[section.type], section.offset, section.size,
                             target, symtab, section.entry_size))
        tables = sections if targets is not None else [*sections, *self._dynamic_tables(sections)]
        boundaries = Counter((start, start + size) for _, _, start, size, *_ in tables
                             if start is not None and size)
        rows, unbounded = [], []
        for locator, encoding, start, size, target, symtab, entry in tables:
            schema = {"RELA": self.reader.structs.Elf_Rela, "REL": self.reader.structs.Elf_Rel}.get(encoding)
            end = None if start is None else start + size
            overlap = end is not None and any(start < b and a < end and
                                              ((a, b) != (start, end) or copies > 1)
                                              for (a, b), copies in boundaries.items())
            if schema is None or start is None or entry != schema.sizeof() or size % entry or overlap:
                unbounded.append({"file": self.file, "table": locator, "encoding": encoding,
                                  "targetSection": target, "fileStart": off(start) if start is not None else None,
                                  "fileEnd": off(end) if end is not None else None})
                continue
            stream = BytesIO(self.read(start, size))
            parsed = []
            for index in range(size // entry):
                rel = schema.parse_stream(stream)
                kind = rel["r_info_type"]
                parsed.append({"file": self.file, "table": locator, "index": index, "kind": kind,
                             "encoding": encoding, "targetSection": target, "offset": off(rel["r_offset"]),
                             "writeBytes": 4 if kind in (2, 4) else None, "addend": rel.get("r_addend"),
                             "symbolTable": symtab, "symbolIndex": rel["r_info_sym"],
                             "effect": "dynamic" if target is None else "object"})
            if any(overflows(row) for row in parsed):
                unbounded.append({"file": self.file, "table": locator, "encoding": encoding,
                                  "targetSection": target, "fileStart": off(start), "fileEnd": off(end)})
            rows.extend(parsed)
        return sorted(rows, key=relocation_key), sorted(unbounded, key=relocation_key)


def overflows(row):
    return int(row["offset"], 16) > (2**64 - 1) - (row["writeBytes"] or 16)
