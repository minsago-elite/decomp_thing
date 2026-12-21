"""Retain the executable listing and assembly surface with original line numbers."""

import re

from .canonical import digest, require

_SECTION = re.compile(rb'^\.section\s+"?([^"\s,]+)')
_SWITCHES = {b".text", b".data", b".bss"}
_UNSUPPORTED = {b".pushsection", b".popsection", b".subsection", b".previous"}
_DEBUG = {b".file", b".loc", b".loc_mark_labels", b".dwarf_file", b".dwarf_loc", b".line"}
_ORDINAL = re.compile(rb"^\s*(\d+)\s")


def project(elf, listing, assembly):
    executable = {section.name for section in elf.sections if section.executable}
    current = b".text"
    authorized = set()
    assembly_view = []
    for ordinal, line in enumerate(assembly.splitlines(), 1):
        body = line.split(b"#", 1)[0].strip()
        tokens = body.split(maxsplit=1)
        operation = tokens[0] if tokens else b""
        require(operation not in _UNSUPPORTED, "unsupported assembly section switch")
        if body in _SWITCHES:
            current = body
        elif match := _SECTION.match(body):
            current = match[1]
        if current in executable and operation not in _DEBUG and not operation.startswith(b".cfi_"):
            authorized.add(ordinal)
            assembly_view.append(line)
        else:
            assembly_view.append(b"")
    listing_view, accessed = [], []
    for line_number, line in enumerate(listing.splitlines(), 1):
        match = _ORDINAL.match(line)
        if match and int(match[1]) in authorized:
            listing_view.append(line)
            accessed.append(line_number)
        else:
            listing_view.append(b"")
    listing_bytes, assembly_bytes = (b"\n".join(rows) + b"\n" for rows in (listing_view, assembly_view))
    return listing_bytes, assembly_bytes, {
        "assemblyLines": sorted(authorized), "listingLines": accessed,
        "assemblySha256": digest(assembly_bytes), "listingSha256": digest(listing_bytes),
    }
