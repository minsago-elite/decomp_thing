"""Read same-link ELF, GAS, BFD and DWARF evidence for the authored controls."""

from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import shutil
import struct

from elftools.common.exceptions import ELFError
from elftools.dwarf.descriptions import describe_form_class
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_RELOC_TYPE_x64
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from oracle.elf_oracle import inspect_elf, _allocated_sections, _program_header_layout
from oracle.call_pairs.toolchain.metadata import VerificationError, require
from .capture import run_logged


@dataclass(frozen=True)
class Instruction:
    pc: int
    raw: bytes
    mnemonic: str
    operand: str


def loaded_image(path):
    inspected = inspect_elf(path)
    header = inspected["header"]
    require(header["class"] == "ELF64" and header["dataEncoding"] == "little-endian"
            and header["machine"] == 62 and header["typeName"] in {"ET_DYN", "ET_EXEC"},
            "only little-endian x86-64 linked images are supported")
    raw = bytearray(path.read_bytes())
    require(header["headerSize"] == 64, "unexpected ELF64 header size")
    # ELF section-table offset/count/name-index describe the on-disk table.
    # GNU strip rewrites them, even when the header lies inside the first LOAD.
    raw[40:48] = bytes(8)
    raw[60:64] = bytes(4)
    notes = [section for section in inspected["sections"] if section["name"] == ".note.gnu.build-id"]
    require(len(notes) == 1, "expected one GNU build ID note")
    note = notes[0]
    note_start = note["offset"]
    note_data = raw[note_start:note_start + note["size"]]
    require(note["allocated"] and not note["executable"] and len(note_data) == 36
            and struct.unpack_from("<III", note_data) == (4, 20, 3)
            and note_data[12:16] == b"GNU\x00"
            and inspected["buildIds"] == [note_data[16:].hex()], "unsupported GNU build ID note")
    descriptor = note_start + 16
    code_data = raw.copy()
    code_data[descriptor:descriptor + 20] = bytes(20)
    loads = []
    for segment in inspected["programHeaders"]:
        if segment["typeName"] != "PT_LOAD":
            continue
        offset = segment["offset"]
        data = raw[offset:offset + segment["fileSize"]]
        loads.append({"index": segment["index"], "bytes": len(data),
                      "raw_sha256": segment["contentSha256"],
                      "normalized_sha256": hashlib.sha256(data).hexdigest(),
                      "without_build_id_sha256": hashlib.sha256(
                          code_data[offset:offset + segment["fileSize"]]).hexdigest()})
    enclosing = [segment for segment in inspected["programHeaders"]
                 if segment["typeName"] == "PT_LOAD"
                 and segment["offset"] <= note_start
                 and descriptor + 20 <= segment["offset"] + segment["fileSize"]]
    require(len(enclosing) == 1 and not enclosing[0]["flags"] & 1
            and note["address"] == enclosing[0]["virtualAddress"] + note_start - enclosing[0]["offset"],
            "build ID note is not uniquely mapped in a non-executable segment")
    require(loads and inspected["executableLoad"]["bytes"] > 0, "missing executable image")
    return {
        "identity": inspected["identity"],
        "program_headers": _program_header_layout(inspected),
        "allocated_sections": _allocated_sections(inspected),
        "executable_load": inspected["executableLoad"],
        "build_ids": inspected["buildIds"],
        "build_id_descriptor_offset": descriptor,
        "loads": loads,
        "metadata": inspected["metadata"],
    }


def loaded_differences(left, right, *, ignore_build_id_descriptor=False):
    def semantic_view(image):
        parts = {key: image[key] for key in (
            "identity", "program_headers", "allocated_sections", "executable_load", "build_ids")}
        parts["build_id_descriptor_offset"] = image["build_id_descriptor_offset"]
        digest = "normalized_sha256"
        if ignore_build_id_descriptor:
            parts.pop("build_ids")
            parts["allocated_sections"] = [
                {**section, "contentSha256": None} if section["name"] == ".note.gnu.build-id" else section
                for section in image["allocated_sections"]
            ]
            digest = "without_build_id_sha256"
        parts["loads"] = [{key: item[key] for key in ("index", "bytes", digest)}
                          for item in image["loads"]]
        return parts

    left, right = semantic_view(left), semantic_view(right)
    return {key: [left[key], right[key]] for key in left if left[key] != right[key]}


def verify_twins(rich, stripped):
    require(rich["metadata"]["hasDwarf"] and rich["metadata"]["hasStaticSymbols"],
            "rich link is missing DWARF or static symbols")
    require(not stripped["metadata"]["hasDwarf"] and not stripped["metadata"]["hasStaticSymbols"],
            "stripped twin retains rich metadata")
    require(not loaded_differences(rich, stripped), "rich/stripped loaded semantics differ")


def executable_section(elf, section_id):
    section = elf.get_section(section_id)
    require(section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] & 6 == 6,
            "function is outside an allocated executable section")
    return section


def function_symbol(elf, name):
    symtab = elf.get_section_by_name(".symtab")
    require(isinstance(symtab, SymbolTableSection), "missing static symbol table")
    matches = symtab.get_symbol_by_name(name) or []
    require(len(matches) == 1, f"missing or duplicate symbol {name}")
    sym = matches[0]
    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_info"]["bind"] == "STB_GLOBAL"
            and sym["st_other"]["visibility"] == "STV_DEFAULT" and sym["st_size"] > 0
            and isinstance(sym["st_shndx"], int), f"unsupported function symbol {name}")
    section = executable_section(elf, sym["st_shndx"])
    start = sym["st_value"]
    stop = start + sym["st_size"]
    require(section["sh_addr"] <= start < stop <= section["sh_addr"] + section["sh_size"],
            f"symbol {name} extends outside its section")
    aliases = [other.name for other in symtab.iter_symbols()
               if other["st_shndx"] == sym["st_shndx"] and other["st_info"]["type"] == "STT_FUNC"
               and (start <= other["st_value"] < stop
                    or other["st_value"] < start < other["st_value"] + other["st_size"])]
    require(aliases == [name], f"ambiguous function ownership: {name}")
    return sym, section


def placement(text, obj_name, input_section, linked_section):
    _, marker, body = text.partition("Linker script and memory map\n")
    require(marker, "missing BFD memory map")
    require(body.splitlines().count(f"LOAD {obj_name}") == 1, f"missing or repeated load: {obj_name}")
    section = None
    placements = []
    for line in body.splitlines():
        if match := re.match(r"^(\.[\w.-]+)\s+0x[0-9a-f]+(?:\s+0x[0-9a-f]+)?\s*$", line):
            section = match[1]
        if match := re.fullmatch(r"\s+(\.[\w.-]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s*", line):
            if (match[1], match[4]) == (input_section, obj_name):
                placements.append((section, int(match[2], 16), int(match[3], 16)))
    require(len(placements) == 1 and placements[0][0] == linked_section,
            f"ambiguous or missing section placement for {obj_name}:{input_section}")
    return placements[0][1:]


def decode(disassembly, start, size, section):
    rows = []
    data = section.data()
    section_base = section["sh_addr"]
    for line in disassembly.splitlines():
        match = re.fullmatch(r"\s*([\da-f]+):\t([\da-f ]+)\t\s*(\S+)\s*(.*?)\s*", line)
        if match is None:
            continue
        pc = int(match[1], 16)
        if start <= pc < start + size:
            raw = bytes.fromhex(match[2])
            offset = pc - section_base
            require(raw and raw == data[offset:offset + len(raw)] and match[3] != "(bad)"
                    and not match[3].startswith("."), "disassembler/ELF byte or instruction mismatch")
            rows.append(Instruction(pc, raw, match[3], match[4]))
    cursor = start
    for row in rows:
        require(row.pc == cursor, f"noncontiguous or repeated decode at {cursor:#x}")
        cursor += len(row.raw)
    require(cursor == start + size, "incomplete decode of declared function extent")
    return rows


def direct_calls(instructions):
    calls = []
    for index, row in enumerate(instructions):
        if row.mnemonic not in ("call", "callq"):
            continue
        require(row.raw[0] == 0xe8 and len(row.raw) == 5,
                f"unsupported non-e8 near direct call at {row.pc:#x}")
        require(index + 1 < len(instructions), f"no following instruction for {row.pc:#x}")
        successor = instructions[index + 1].pc
        target = successor + int.from_bytes(row.raw[1:], "little", signed=True)
        require(re.match(r"^[0-9a-f]+(?:\s|$)", row.operand)
                and int(row.operand.split()[0], 16) == target, "disassembly target disagrees with bytes")
        calls.append((row, successor, target))
    return calls


def assembly_sections(lines):
    current = ".text"
    sections = {}
    for number, line in enumerate(lines, 1):
        body = line.strip().split("#", 1)[0].strip()
        if body in (".text", ".data", ".bss"):
            current = body
        elif match := re.match(r'^\.section\s+"?([^"\s,]+)', body):
            current = match[1]
        elif re.match(r"^\.(?:subsection|pushsection|popsection|previous)\b", body):
            current = None
        sections[number] = current
    return sections


def listing_calls(listing, assembly, section, offsets):
    lines = assembly.splitlines()
    sections = assembly_sections(lines)
    calls = {}
    pending = None
    for row in listing.splitlines():
        if match := re.match(r"^\s*(\d+)\s+([0-9a-f]+)\s+([0-9A-F]+)\s*\t(.*)$", row):
            line_no, offset = int(match[1]), int(match[2], 16)
            pending = None
            source = match[4].strip()
            call = re.fullmatch(r"callq?\s+([A-Za-z_.$][\w.$]*)(?:@PLT)?(?:\s+#.*)?", source)
            if sections.get(line_no) == section and offset in offsets and call:
                require(source == lines[line_no - 1].strip() and offset not in calls,
                        "GAS listing has unbound or duplicate call text")
                calls[offset] = {"line": line_no, "target": call[1],
                                 "raw": bytes.fromhex(match[3])}
                pending = offset
        elif match := re.fullmatch(r"\s*(\d+)\s+([0-9A-F]+)\s*", row):
            if pending is not None and int(match[1]) == calls[pending]["line"]:
                calls[pending]["raw"] += bytes.fromhex(match[2])
        else:
            pending = None
    require(calls.keys() == offsets, "missing GAS listing for an ordinary call")
    return calls


def section_relocations(elf, section_id):
    return [(section, rel) for section in elf.iter_sections()
            if isinstance(section, RelocationSection) and section["sh_info"] == section_id
            for rel in section.iter_relocations()]


def relocation_intersects(relocation, start, stop):
    kind = relocation["r_info_type"]
    offset = relocation["r_offset"]
    # Known rel32 relocations write four bytes. Reject unknown relocations
    # conservatively if their x86-64 data field could reach these bytes.
    width = 4 if kind in (ENUM_RELOC_TYPE_x64["R_X86_64_PC32"],
                          ENUM_RELOC_TYPE_x64["R_X86_64_PLT32"]) else 16
    return offset < stop and offset + width > start


def verify_relocation(elf, relocations, row, listing_target):
    # The displacement occupies the four bytes immediately after the checked E8 opcode.
    overlapping = [(sect, rel) for sect, rel in relocations
                   if relocation_intersects(rel, row.pc, row.pc + len(row.raw))]
    require(len(overlapping) == 1, "missing or ambiguous relocation in whole object call")
    sect, rel = overlapping[0]
    require(sect.is_RELA() and rel["r_offset"] == row.pc + 1 and rel["r_info_type"] in (
                ENUM_RELOC_TYPE_x64["R_X86_64_PC32"], ENUM_RELOC_TYPE_x64["R_X86_64_PLT32"])
            and rel["r_addend"] == -4 and row.raw[1:] == bytes(4),
            "unsupported ordinary call relocation")
    symbol = elf.get_section(sect["sh_link"]).get_symbol(rel["r_info_sym"])
    require(symbol.name == listing_target and symbol["st_shndx"] == "SHN_UNDEF"
            and symbol["st_info"]["bind"] == "STB_GLOBAL"
            and symbol["st_other"]["visibility"] == "STV_DEFAULT", "relocation/listing target mismatch")
    return {"section": sect.name, "offset": rel["r_offset"], "target": symbol.name,
            "addend": rel["r_addend"], "type": rel["r_info_type"], "symbol": rel["r_info_sym"]}


def verify_final_call(row, final, return_pc, decoded_destination, target_entry, relocation):
    require(row.raw[0] == final.raw[0] == 0xe8 and len(row.raw) == len(final.raw) == 5,
            "whole call opcode or byte width changed")
    place = final.pc + relocation["offset"] - row.pc
    displacement = target_entry + relocation["addend"] - place
    require(final.raw[1:] == displacement.to_bytes(4, "little", signed=True)
            and decoded_destination == target_entry
            and return_pc == final.pc + len(final.raw),
            "linked target or whole instruction bytes mismatch")


def loaded_function(elf, sym, section):
    start, size = sym["st_value"], sym["st_size"]
    hits = [segment for segment in elf.iter_segments()
            if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 5 == 5
            and segment["p_vaddr"] <= start
            and start + size <= segment["p_vaddr"] + segment["p_filesz"]]
    require(len(hits) == 1, "function is not uniquely mapped by readable executable file bytes")
    segment = hits[0]
    require(section["sh_offset"] + start - section["sh_addr"]
            == segment["p_offset"] + start - segment["p_vaddr"],
            "section and segment byte placement disagree")


def symbol_placement(obj, linked, obj_name, name, map_text):
    obj_sym, obj_section = function_symbol(obj, name)
    linked_sym, linked_section = function_symbol(linked, name)
    base, size = placement(map_text, obj_name, obj_section.name, linked_section.name)
    require(obj_section["sh_addr"] == 0 and size == obj_section["sh_size"]
            and linked_section["sh_addr"] <= base
            and base + size <= linked_section["sh_addr"] + linked_section["sh_size"]
            and base + obj_sym["st_value"] == linked_sym["st_value"]
            and obj_sym["st_size"] == linked_sym["st_size"],
            f"BFD map, object and final symbol disagree for {name}")
    loaded_function(linked, linked_sym, linked_section)
    return obj_sym, obj_section, linked_sym, linked_section, base


def address(die, key):
    attr = die.attributes.get(key)
    if attr is None:
        return None
    # pyelftools resolves DW_FORM_addrx values when reading the DIE.
    require(attr.form in {"DW_FORM_addr", "DW_FORM_addrx", "DW_FORM_addrx1", "DW_FORM_addrx2",
                          "DW_FORM_addrx3", "DW_FORM_addrx4"}
            and type(attr.value) is int and 0 <= attr.value < (1 << 64), f"invalid typed {key}")
    return attr.value


def die_name(die):
    attr = die.attributes.get("DW_AT_name")
    return attr.value.decode("utf-8") if attr and isinstance(attr.value, bytes) else None


def verify_c_linkage_name(die, expected_name):
    for key in ("DW_AT_linkage_name", "DW_AT_MIPS_linkage_name"):
        attribute = die.attributes.get(key)
        if attribute is not None:
            require(attribute.value == expected_name.encode(), "C linkage name mismatch")


def global_die(die):
    attr = die.attributes.get("DW_AT_external")
    return bool(attr and attr.form in {"DW_FORM_flag", "DW_FORM_flag_present"} and attr.value == 1)


def die_flag(die, key):
    attr = die.attributes.get(key)
    if attr is None:
        return False
    require(attr.form in {"DW_FORM_flag", "DW_FORM_flag_present"} and attr.value in (0, 1),
            f"invalid flag {key}")
    return bool(attr.value)


def concrete_die(cus, selection, start, size):
    def unit_matches(cu):
        top = cu.get_top_DIE()
        directory = top.attributes.get("DW_AT_comp_dir")
        name = die_name(top)
        return directory and directory.value == b"/work" and name in {
            selection["unit"], f"/work/{selection['unit']}"}

    matches = [die for cu in cus if unit_matches(cu) for die in cu.iter_DIEs()
               if die.tag == "DW_TAG_subprogram" and die_name(die) == selection["name"]
               and not die_flag(die, "DW_AT_declaration")]
    require(len(matches) == 1 and global_die(matches[0]), "missing or ambiguous concrete DWARF subprogram")
    die = matches[0]
    verify_c_linkage_name(die, selection["name"])
    low = address(die, "DW_AT_low_pc")
    high = die.attributes.get("DW_AT_high_pc")
    require(high and low == start, "DWARF subprogram start does not match exact symbol")
    end = start + high.value if describe_form_class(high.form) == "constant" else address(die, "DW_AT_high_pc")
    require(end == start + size and "DW_AT_ranges" not in die.attributes,
            "DWARF subprogram extent does not match exact symbol")
    return die


def read_site_coordinates(die, row):
    errors = []
    for key, attr in (("instruction_pc", "DW_AT_call_pc"), ("return_pc", "DW_AT_call_return_pc")):
        try:
            row[key] = address(die, attr)
        except VerificationError as exc:
            errors.append(str(exc))
    return errors


def raw_sites(elf, caller, targets, bindings):
    require(elf.has_dwarf_info(strict=True), "missing .debug_info")
    dw = elf.get_dwarf_info()
    cus = list(dw.iter_CUs())
    require(cus and all(cu["version"] == 5 and cu["address_size"] == 8
                        and cu["unit_type"] == "DW_UT_compile" for cu in cus), "unsupported DWARF unit")
    parent = concrete_die(cus, caller, *bindings[caller["name"]])
    definitions = {item["name"]: concrete_die(cus, item, *bindings[item["name"]]) for item in targets}
    sites = []
    for die in parent.iter_children():
        if die.tag not in {"DW_TAG_call_site", "DW_TAG_GNU_call_site"}:
            continue
        row = {"die": die.offset, "parent_die": parent.offset, "cu": die.cu.cu_offset,
               "tag": die.tag, "status": "unproved"}
        sites.append(row)
        try:
            errors = read_site_coordinates(die, row)
            require(not errors, "; ".join(errors))
            require(die.tag == "DW_TAG_call_site" and die.get_parent().offset == parent.offset
                    and not die_flag(die, "DW_AT_call_tail_call"), "unsupported call-site tag, parent or tail")
            require(row["instruction_pc"] is not None or row["return_pc"] is not None,
                    "missing typed call-site coordinates")
            require(not {"DW_AT_call_target", "DW_AT_call_target_clobbered"} & die.attributes.keys(),
                    "unsupported indirect call-site target")
            attr = die.attributes.get("DW_AT_call_origin")
            require(attr and attr.form in {"DW_FORM_ref1", "DW_FORM_ref2", "DW_FORM_ref4",
                                          "DW_FORM_ref8", "DW_FORM_ref_udata", "DW_FORM_ref_addr"},
                    "missing or invalid call-origin reference")
            origin = die.get_DIE_from_attribute("DW_AT_call_origin")
            row["origin_die"] = origin.offset
            row["origin_cu"] = origin.cu.cu_offset
            name = die_name(origin)
            row["origin_name"] = name
            require(origin.tag == "DW_TAG_subprogram" and global_die(origin) and name in definitions,
                    "origin is not an expected external subprogram")
            verify_c_linkage_name(origin, name)
            definition = definitions[name]
            if origin.offset != definition.offset:
                # In these non-LTO C units the compiler declares an external
                # symbol in the caller CU. Its resolution is checked separately
                # against the exact object relocation and placed definition.
                require(origin.cu.cu_offset == parent.cu.cu_offset
                        and origin.get_parent().tag == "DW_TAG_compile_unit"
                        and die_flag(origin, "DW_AT_declaration")
                        and not {"DW_AT_low_pc", "DW_AT_high_pc", "DW_AT_ranges",
                                 "DW_AT_abstract_origin", "DW_AT_specification"} & origin.attributes.keys(),
                        "call origin is not a direct declaration in the caller unit")
            row["definition_die"] = definition.offset
            row["definition_cu"] = definition.cu.cu_offset
            row["status"] = "typed"
        except (ELFError, VerificationError, ValueError, KeyError) as exc:
            row["reason"] = str(exc)
    # Keep nested sites visible but unsupported by this direct-child control.
    direct_ids = {row["die"] for row in sites}
    for die in parent.cu.iter_DIEs():
        if die.tag not in {"DW_TAG_call_site", "DW_TAG_GNU_call_site"} or die.offset in direct_ids:
            continue
        ancestor = die.get_parent()
        while ancestor is not None and ancestor.offset != parent.offset:
            ancestor = ancestor.get_parent()
        if ancestor is not None:
            row = {"die": die.offset, "cu": die.cu.cu_offset, "tag": die.tag,
                   "parent_die": die.get_parent().offset, "status": "unproved",
                   "reason": "nested call-site parent unsupported"}
            errors = read_site_coordinates(die, row)
            if errors:
                row["coordinate_errors"] = errors
            sites.append(row)
    return sites, die_flag(parent, "DW_AT_call_all_calls"), parent.offset


def reconcile_calls(calls, sites):
    """Require both endpoint projections to be injective before comparing targets."""
    keys = ("instruction_pc", "return_pc")
    machine_counts = {key: Counter(call[key] for call in calls) for key in keys}
    site_counts = {key: Counter(site[key] for site in sites if site.get(key) is not None)
                   for key in keys}
    results = []
    for call in calls:
        result = {**call, "status": "unproved"}
        results.append(result)
        if any(machine_counts[key][call[key]] != 1 for key in keys):
            result["reason"] = "ambiguous machine coordinates"
            continue
        candidates = [site for site in sites if any(site.get(key) == call[key] for key in keys)]
        if not candidates:
            result["reason"] = "missing typed call-site record"
            continue
        if len(candidates) != 1 or any(site_counts[key][call[key]] > 1 for key in keys):
            result["reason"] = "ambiguous typed call-site coordinates"
            continue
        site = candidates[0]
        result["site_die"] = site["die"]
        if site["status"] != "typed" or any(site.get(key) not in (None, call[key]) for key in keys):
            result["reason"] = "call-site record unsupported or typed coordinates disagree"
        elif site["origin_name"] != call["target"]:
            result["reason"] = "DWARF origin disagrees with independently linked call target"
        else:
            result["status"] = "associated"
    return results


def positive_only(calls):
    return {
        "local_associations": sum(call["status"] == "associated" for call in calls),
        "verified_negatives": [],
        "negative_coverage": "unavailable: no independently closed source coverage",
        "reference_authority": "unavailable: no reviewed authenticated source contract",
        "confirmatory_use": "withheld",
    }


def associate_inspection(calls, sites, dwarf_error=None):
    associations = reconcile_calls(calls, sites)
    if dwarf_error is not None:
        for association in associations:
            association["status"] = "unproved"
            association["reason"] = f"DWARF inspection unavailable: {dwarf_error}"
    return associations


def inspect_calls(attempt, output, control):
    work = attempt / "work"
    caller = control["caller"]
    caller_obj = Path(caller["unit"]).with_suffix(".o").name
    objdump = shutil.which("objdump")
    readelf = shutil.which("readelf")
    require(objdump and readelf, "GNU objdump and readelf are required for offline inspection")
    for name, argv in (
        ("objdump-version", [objdump, "--version"]),
        ("readelf-version", [readelf, "--version"]),
        ("readelf-rich", [readelf, "-W", "-hlSsr", "--debug-dump=info", str(work / "rich")]),
        ("readelf-stripped", [readelf, "-W", "-hlSsr", str(work / "stripped")]),
        *((f"readelf-{path.stem}", [readelf, "-W", "-hSsr", str(path)])
          for path in sorted(work.glob("*.o"))),
    ):
        require(run_logged(argv, output, name)["returncode"] == 0, f"inspection failed: {name}")
    with ExitStack() as stack:
        names = {caller_obj, *(Path(item["unit"]).with_suffix(".o").name for item in control["targets"])}
        objects = {name: ELFFile(stack.enter_context((work / name).open("rb"))) for name in names}
        linked = ELFFile(stack.enter_context((work / "rich").open("rb")))
        require(linked.elfclass == 64 and linked.little_endian and linked["e_machine"] == "EM_X86_64"
                and linked["e_type"] in ("ET_DYN", "ET_EXEC"), "unsupported linked ELF")
        require(all(obj.elfclass == 64 and obj.little_endian and obj["e_machine"] == "EM_X86_64"
                    and obj["e_type"] == "ET_REL" for obj in objects.values()), "unsupported object ELF")
        map_text = (work / "link.map").read_text()
        obj = objects[caller_obj]
        obj_sym, obj_text, final_sym, final_text, base = symbol_placement(
            obj, linked, caller_obj, caller["name"], map_text)
        bindings = {caller["name"]: (final_sym["st_value"], final_sym["st_size"])}
        placed_targets = {}
        for target in control["targets"]:
            obj_name = Path(target["unit"]).with_suffix(".o").name
            name = target["name"]
            _, _, sym, _, _ = symbol_placement(objects[obj_name], linked, obj_name, name, map_text)
            bindings[name] = (sym["st_value"], sym["st_size"])
            placed_targets[name] = sym["st_value"]
        require(len(set(placed_targets.values())) == len(placed_targets), "linked targets share addresses")
        decoded = []
        for name, sect, sym in ((caller_obj, obj_text, obj_sym), ("rich", final_text, final_sym)):
            stem = f"decode-{name}"
            args = [objdump, "-d", "--insn-width=16", "-j", sect.name, str(work / name)]
            require(run_logged(args, output, stem)["returncode"] == 0, f"disassembly failed: {name}")
            dump = (output / f"{stem}.stdout").read_text()
            decoded.append(direct_calls(decode(dump, sym["st_value"], sym["st_size"], sect)))
        obj_calls, linked_calls = decoded
        offsets = {row.pc for row, _, _ in obj_calls}
        listing = listing_calls((work / Path(caller_obj).with_suffix(".lst")).read_text(),
                                (work / Path(caller_obj).with_suffix(".s")).read_text(),
                                obj_text.name, offsets)
        relocations = section_relocations(obj, obj_sym["st_shndx"])
        dynamic = []
        for section in linked.iter_sections():
            if section["sh_flags"] & 2:
                require(section["sh_type"] != "SHT_RELR", "unsupported packed dynamic relocations")
                if isinstance(section, RelocationSection):
                    dynamic.extend(section.iter_relocations())
        finals = {row.pc: (row, successor, dest) for row, successor, dest in linked_calls}
        require({base + pc for pc in offsets} == finals.keys(), "object/linked call inventory differs")
        calls = []
        for original, successor, _ in obj_calls:
            line = listing[original.pc]
            require(line["raw"] == original.raw, "listing bytes differ from measured object")
            rel = verify_relocation(obj, relocations, original, line["target"])
            name = rel["target"]
            require(name in placed_targets, "relocation target outside authored selection")
            final, return_pc, destination = finals[base + original.pc]
            require(base + successor == return_pc and
                    not any(relocation_intersects(reloc, final.pc, return_pc) for reloc in dynamic),
                    "successor placement or loaded relocation conflict")
            verify_final_call(original, final, return_pc, destination, placed_targets[name], rel)
            calls.append({"instruction_pc": final.pc, "return_pc": return_pc, "target": name,
                          "destination": destination, "object_instruction": original.pc,
                          "object_return": successor, "input_section": obj_text.name,
                          "placement": base, "assembly_line": line["line"], "relocation": rel,
                          "object_bytes": original.raw.hex(), "linked_bytes": final.raw.hex()})
        require(Counter(call["target"] for call in calls) == Counter(placed_targets.keys()),
                "machine call census differs from authored control")
        try:
            sites, all_calls, parent = raw_sites(linked, caller, control["targets"], bindings)
            dwarf_error = None
        except (ELFError, VerificationError, ValueError, KeyError) as exc:
            sites, all_calls, parent, dwarf_error = [], None, None, str(exc)
        associations = associate_inspection(calls, sites, dwarf_error)
        return {"caller": caller, "caller_die": parent, "dwarf_all_calls_flag": all_calls,
                "dwarf_error": dwarf_error, "raw_sites": sites, "calls": associations,
                "scope": positive_only(associations)}
