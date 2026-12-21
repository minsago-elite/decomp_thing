"""Check the authored function oracle against each reader's native observations."""

from oracle.call_pairs.same_link_source.canonical import require


def _verify_symbols(elf, claims):
    symbols = {(item.table, item.index): item for item in elf.symbols()}
    base = min(segment.address for segment in elf.loads if segment.memory)
    for claim in claims.values():
        symbol = symbols.get(tuple(claim["symbol"][2:]))
        require(symbol is not None and claim["symbol"][:2] == ["elf-symbol", elf.file] and
                (symbol.kind, symbol.binding, symbol.visibility, symbol.name) == (2, 1, 0, claim["name"].encode()),
                "stale fixture symbol reference")
        require((symbol.address - base, symbol.address + symbol.size - base) ==
                (int(claim["rva"], 16), int(claim["endRva"], 16)), "stale fixture symbol extent")
        where = elf.sections[symbol.section]
        require(where.executable and elf.mapped(symbol.address, symbol.size, executable=True) ==
                where.offset + symbol.address - where.address, "fixture symbol outside executable bytes")
    return symbols


def verify_functions(raw, claims, mode, *, failed=False):
    from oracle.call_pairs.same_link_source import dwarf

    if mode == "producer":
        from oracle.call_pairs.same_link_source.elf import Elf

        reader, resolve = Elf, dwarf.value_for
    else:
        from oracle.call_pairs.same_link_source import recon_dwarf
        from oracle.call_pairs.same_link_source.recon_elf import ReconstructionElf
        reader, resolve = ReconstructionElf, recon_dwarf.resolve
    elf = reader.full(raw, "a/fixture/rich")
    section = elf.named(b".debug_info")
    sections = {item.name: elf.section_data(item) for item in elf.sections if item.name in dwarf.DEBUG_SECTIONS}
    walk = (dwarf.walk_cursor(section.index, sections) if mode == "producer"
            else recon_dwarf.walk_pyelftools(section.index, sections, raw))
    units = [next(walk), next(walk)]
    if not failed:
        require(next(walk, None) is None, "unexpected function oracle DWARF unit")
    nodes = {int(die.locator[3], 16): die for unit in units for die in unit.nodes}
    owners = {int(die.locator[3], 16): unit for unit in units for die in unit.nodes}
    symbols = _verify_symbols(elf, claims)
    for claim in claims.values():
        locator = claim["die"]
        die = nodes.get(int(locator[3], 16))
        require(die is not None and die.locator == locator, "stale fixture DIE locator")
        symbol = symbols[tuple(claim["symbol"][2:])]
        unit = owners[int(locator[3], 16)]
        attributes = {attr.code: resolve(attr, unit, nodes, sections) for attr in die.attrs}
        require(die.parent == int(unit.nodes[0].locator[3], 16) and
                attributes[dwarf.A("name")] == ("string-bytes", symbol.name.hex()) and
                attributes[dwarf.A("external")] == ("flag", True) and
                int(attributes[dwarf.A("low_pc")][1], 16) == symbol.address and
                int(attributes[dwarf.A("high_pc")][1], 16) == symbol.size, "fixture DIE does not match symbol")
