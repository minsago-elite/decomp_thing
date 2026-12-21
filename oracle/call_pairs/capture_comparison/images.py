"""Attribute literal byte changes and compare loader-relevant ELF records."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import groupby, zip_longest

from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from oracle.call_pairs.compiler_controls.capture import file_identity
from oracle.call_pairs.compiler_controls.evidence import loaded_differences, loaded_image, verify_twins
from oracle.call_pairs.toolchain.metadata import require
from oracle.elf_oracle import inspect_elf

HEADER_RANGES = (
    (0, 16, "e_ident"), (16, 18, "e_type"), (18, 20, "e_machine"),
    (20, 24, "e_version"), (24, 32, "e_entry"), (32, 40, "e_phoff"),
    (40, 48, "e_shoff"), (48, 52, "e_flags"), (52, 54, "e_ehsize"),
    (54, 56, "e_phentsize"), (56, 58, "e_phnum"), (58, 60, "e_shentsize"),
    (60, 62, "e_shnum"), (62, 64, "e_shstrndx"),
)


def parts_changed(left, right):
    return {key: [left.get(key), right.get(key)] for key in sorted(left.keys() | right.keys())
            if left.get(key) != right.get(key)}


def span(data):
    return {"size": len(data), "sha256": sha256(data).hexdigest()}


def section_index(elf, index):
    return elf.get_section(index).name if isinstance(index, int) else index


def symbol_record(symbol, elf):
    return {"name": symbol.name, "value": symbol["st_value"], "size": symbol["st_size"],
            "type": symbol["st_info"]["type"], "binding": symbol["st_info"]["bind"],
            "visibility": symbol["st_other"]["visibility"],
            "section": section_index(elf, symbol["st_shndx"])}


def elf_records(path):
    file_identity(path)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        records = {"sections": {}, "symbols": {}, "relocations": {}}
        for section in elf.iter_sections():
            name = section.name
            require(name not in records["sections"], "ambiguous section name")
            raw = section.data() if section["sh_type"] != "SHT_NOBITS" else b""
            h = section.header
            records["sections"][name] = {
                "type": h["sh_type"], "flags": h["sh_flags"], "address": h["sh_addr"],
                "file_offset": h["sh_offset"], "size": h["sh_size"],
                "alignment": h["sh_addralign"], "entry_size": h["sh_entsize"],
                "link": section_index(elf, h["sh_link"]) if h["sh_link"] else None,
                "info": h["sh_info"], "bytes": span(raw) if h["sh_type"] != "SHT_NOBITS" else None,
            }
            if isinstance(section, SymbolTableSection):
                records["symbols"][name] = [symbol_record(sym, elf) for sym in section.iter_symbols()]
            if isinstance(section, RelocationSection):
                symbols = elf.get_section(section["sh_link"])
                records["relocations"][name] = [
                    {"offset": rel["r_offset"], "type": rel["r_info_type"],
                     "addend": rel["r_addend"] if rel.is_RELA() else None,
                     "symbol_index": rel["r_info_sym"],
                     "symbol": symbol_record(symbols.get_symbol(rel["r_info_sym"]), elf)}
                    for rel in section.iter_relocations()
                ]
        return {"file": file_identity(path), "elf_type": elf["e_type"], **records}


def covered(loads, address, size, limit):
    matches = [load for load in loads if load["virtualAddress"] <= address
               and address + size <= load["virtualAddress"] + load[limit]]
    require(len(matches) == 1, "address range does not have exactly one load mapping")
    return matches[0]


def map_file(loads, address, size):
    load = covered(loads, address, size, "fileSize")
    return load["offset"] + address - load["virtualAddress"]


def relocation_effects(path, loads):
    """Resolve the frozen ELF's RELA writes to relative or symbolic effects at a common base."""
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        dynamic = [segment for segment in elf.iter_segments() if isinstance(segment, DynamicSegment)]
        require(len(dynamic) <= 1, "ambiguous dynamic segment")
        allocated = {sec.name for sec in elf.iter_sections()
                     if sec["sh_flags"] & 2 and isinstance(sec, RelocationSection)}
        require(not any(sec["sh_flags"] & 2 and sec["sh_type"] == "SHT_RELR"
                        for sec in elf.iter_sections()), "unsupported packed dynamic relocation section")
        if not dynamic:
            require(not allocated, "allocated relocations without a dynamic segment")
            return {"tables": [], "writes": []}
        segment = dynamic[0]
        require(map_file(loads, segment["p_vaddr"], segment["p_filesz"]) == segment["p_offset"],
                "dynamic segment is not mapped at the declared offset")
        tags = defaultdict(list)
        for tag in segment.iter_tags():
            tags[tag.entry.d_tag].append(tag.entry.d_val)

        def tag(name, default=None):
            values = tags.get(name, [])
            require(len(values) <= 1, f"ambiguous dynamic tag {name}")
            return values[0] if values else default

        require(not tags.keys() & {"DT_REL", "DT_RELSZ", "DT_RELENT", "DT_RELR", "DT_RELRSZ",
                                     "DT_RELRENT", "DT_TEXTREL"}, "unsupported dynamic relocations")
        ranges = []
        if "DT_RELA" in tags or "DT_RELASZ" in tags:
            require(tag("DT_RELAENT") == 24, "unsupported dynamic RELA entry length")
            ranges.append((tag("DT_RELA"), tag("DT_RELASZ")))
        if "DT_JMPREL" in tags or "DT_PLTRELSZ" in tags:
            require(tag("DT_PLTREL") == 7, "unsupported PLT relocation encoding")
            ranges.append((tag("DT_JMPREL"), tag("DT_PLTRELSZ")))
        writes, tables = [], []
        used = set()
        targets = set()
        for address, size in ranges:
            require(isinstance(address, int) and isinstance(size, int) and size > 0 and size % 24 == 0,
                    "malformed dynamic RELA range")
            file_offset = map_file(loads, address, size)
            found = [sec for sec in elf.iter_sections() if isinstance(sec, RelocationSection)
                     and sec.is_RELA() and sec["sh_flags"] & 2 and sec["sh_addr"] == address
                     and sec["sh_size"] == size and sec["sh_offset"] == file_offset
                     and sec["sh_entsize"] == 24]
            require(len(found) == 1, "unbound dynamic RELA table")
            section = found[0]
            require(section.name not in used, "reused dynamic RELA table")
            used.add(section.name)
            symbols = elf.get_section(section["sh_link"])
            require(isinstance(symbols, SymbolTableSection) and symbols["sh_type"] == "SHT_DYNSYM"
                    and symbols["sh_addr"] == tag("DT_SYMTAB") and symbols["sh_entsize"] == tag("DT_SYMENT")
                    and symbols["sh_offset"] == map_file(loads, symbols["sh_addr"], symbols["sh_size"]),
                    "unbound dynamic symbol table")
            tables.append({"name": section.name, "address": address, "offset": file_offset,
                           **span(section.data())})
            for rel in section.iter_relocations():
                address = rel["r_offset"]
                kind, index, addend = rel["r_info_type"], rel["r_info_sym"], rel["r_addend"]
                require(not any(address < other + 8 and other < address + 8 for other in targets),
                        "overlapping dynamic relocations")
                targets.add(address)
                load = covered(loads, address, 8, "memorySize")
                require(load["flags"] & 2 and not load["flags"] & 1,
                        "dynamic relocation writes outside writable non-executable loads")
                row = {"address": address, "width": 8, "load": load["index"], "type": kind}
                if kind == 8 and index == 0:
                    row.update(effect="load bias + addend", addend=addend)
                else:
                    require(kind in (6, 7) and 0 < index < symbols.num_symbols() and addend == 0,
                            "unsupported x86-64 dynamic relocation")
                    row.update(effect="resolved dynamic symbol address", symbol_index=index,
                               symbol=symbol_record(symbols.get_symbol(index), elf))
                writes.append(row)
        require(used == allocated,
                "allocated relocation not accounted for by dynamic tags")
        return {"tables": tables, "writes": writes}


@dataclass(frozen=True)
class Image:
    raw: bytes
    regions: list
    report: dict


def image(path):
    file_identity(path)
    raw = path.read_bytes()
    elf = inspect_elf(path)
    semantic = loaded_image(path)
    header = elf["header"]
    loads = [item for item in elf["programHeaders"] if item["typeName"] == "PT_LOAD"]
    last_end = 0
    for load in sorted(loads, key=lambda row: row["virtualAddress"]):
        align = load["alignment"]
        start = load["virtualAddress"]
        end = start + load["memorySize"]
        require(load["memorySize"] >= load["fileSize"] and end <= 2**64 and start >= last_end
                and (align <= 1 or ((align & (align - 1)) == 0 and (load["offset"] - start) % align == 0)),
                "invalid or overlapping load geometry")
        last_end = end
    regions = [(a, b, {"kind": "ELF-header", "field": label}) for a, b, label in HEADER_RANGES]
    for label, prefix in (("program-header-table", "program"), ("section-header-table", "section")):
        start = header[f"{prefix}HeaderOffset"]
        size = header[f"{prefix}HeaderEntrySize"] * header[f"{prefix}HeaderCount"]
        regions.append((start, start + size, {"kind": label}))
    for section in elf["sections"]:
        if section["fileBacked"] and section["size"]:
            start = section["offset"]
            regions.append((start, start + section["size"],
                            {"kind": "allocated-section" if section["allocated"] else "nonallocated-section",
                             "name": section["name"]}))
    for load in loads:
        start = load["offset"]
        regions.append((start, start + load["fileSize"], {"kind": "PT_LOAD", "index": load["index"],
                        "flags": load["flagNames"], "virtual_address_delta": load["virtualAddress"] - start}))
    descriptor = semantic["build_id_descriptor_offset"]
    regions.extend([
        (descriptor - 16, descriptor - 4, {"kind": "GNU-build-ID-note-header"}),
        (descriptor - 4, descriptor, {"kind": "GNU-build-ID-note-owner"}),
        (descriptor, descriptor + 20, {"kind": "GNU-build-ID-descriptor"}),
    ])
    return Image(raw, regions, {
        "file": span(raw), "header": header, "semantic": semantic,
        "literal_loads": [{"index": load["index"],
                           **span(raw[load["offset"]:load["offset"] + load["fileSize"]]),
                           "zero_fill": [load["virtualAddress"] + load["fileSize"],
                                         load["virtualAddress"] + load["memorySize"]]}
                          for load in loads],
        "relocation_effects": relocation_effects(path, loads),
        "sections": {section["name"]: section for section in elf["sections"]},
    })


def changed_ranges(left, right):
    """Split offset differences wherever either file's classification changes."""
    ends = {0, len(left.raw), len(right.raw)}
    for start, stop, _ in left.regions + right.regions:
        ends.update((start, stop))
    limit = max(len(left.raw), len(right.raw))
    boundaries = sorted(point for point in ends if point <= limit)
    result = []
    for start, stop in zip(boundaries, boundaries[1:]):
        a, b = left.raw[start:stop], right.raw[start:stop]
        if a == b:
            continue
        kinds = [[entry for lo, hi, entry in side.regions if lo <= start < hi]
                 if start < len(side.raw) else [{"kind": "absent"}] for side in (left, right)]
        pairs = enumerate(zip_longest(a, b))
        for different, group in groupby(pairs, key=lambda item: item[1][0] != item[1][1]):
            if not different:
                continue
            first, _ = next(group)
            last = first
            for last, _ in group:
                pass
            lo, hi = first + start, last + 1 + start
            result.append({"offset": lo, "end": hi, "regions": kinds,
                           "before": span(left.raw[lo:hi]), "after": span(right.raw[lo:hi])})
    return result


def compare_images(left, right):
    a, b = left.report, right.report
    ranges = changed_ranges(left, right)
    literal = {key: [x, y] for key, x, y in (
        ("program_headers", a["semantic"]["program_headers"], b["semantic"]["program_headers"]),
        ("loaded_bytes_and_zero_fill", a["literal_loads"], b["literal_loads"]),
        ("relocation_effects", a["relocation_effects"], b["relocation_effects"]),
    ) if x != y}
    return {"literal_equal": not literal, "literal_differences": literal, "file_ranges": ranges,
            "header_fields": parts_changed(a["header"], b["header"]),
            "section_records": parts_changed(a["sections"], b["sections"]),
            "header_normalized": loaded_differences(a["semantic"], b["semantic"]),
            "header_and_descriptor_normalized": loaded_differences(
                a["semantic"], b["semantic"], ignore_build_id_descriptor=True)}


def twin_check(rich, stripped):
    verify_twins(rich.report["semantic"], stripped.report["semantic"])
    require(rich.report["relocation_effects"] == stripped.report["relocation_effects"],
            "rich/stripped dynamic relocation effects differ")
    comparison = compare_images(rich, stripped)
    for row in comparison["file_ranges"]:
        if any(region["kind"] == "PT_LOAD" for side in row["regions"] for region in side):
            require(all(any(region.get("field") in {"e_shoff", "e_shnum", "e_shstrndx"}
                            for region in side) for side in row["regions"]),
                    "rich/stripped mapped change outside section table fields")
    return comparison
