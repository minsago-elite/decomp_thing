"""Decoder adapters for the finite authored x86-64 controls."""

from oracle.call_pairs.same_link_source.canonical import parse, require
from dataclasses import replace
from struct import unpack_from

from oracle.call_pairs.same_link_source.decoder import Instruction, classify, immediate


def bounded_primary(address, data):
    require(0 <= address < 0x200 and 0 < len(data) <= 0x180 and address + len(data) <= 0x200,
            "outside authored decoder profile")
    rows = []
    offset = 0
    while offset < len(data):
        opcode = data[offset]
        if opcode in (0x90, 0xc3, 0xcc):
            size = 1
        elif opcode in (0xe8, 0xe9) and len(data) - offset >= 5:
            unpack_from("<i", data, offset + 1)
            size = 5
        else:
            return rows, "undecoded-range"
        raw = data[offset:offset + size]
        observation = Instruction(address + offset, raw, "bounded authored opcode", classify(raw, ""))
        try:
            observation = replace(observation, target=immediate(observation))
        except ValueError as error:
            require(str(error) == "arithmetic-overflow", "unexpected authored decode failure")
            observation = replace(observation, issue=str(error))
        rows.append(observation)
        offset += size
    return rows, None


def _rows(raw):
    if raw is None:
        return ()
    document = parse(raw)
    require(set(document) == {"schemaVersion", "profile", "windows"} and
            document["schemaVersion"] == 1 and document["profile"] == "authored-unclassified-x86-64",
            "unexpected authored decoder scope")
    return document["windows"]


def producer(native, raw):
    observations = {}
    for file, section, address, encoded in _rows(raw):
        key = file, section
        starts = {("a/fixture/rich", 3): 0x105,
                  ("a/fixture/caller.o", 2): 0x85, ("a/fixture/caller.o", 5): 0}
        require(key not in observations and type(section) is int and type(address) is int
                and address == starts.get(key)
                and encoded == "0f3f", "invalid authored decoder observation")
        observations[key] = address, bytes.fromhex(encoded)
    seen = set()

    def decode(file, section, start, data):
        key = file, section
        if key not in observations:
            return native(start, data)
        address, expected = observations[key]
        relative = address - start
        if relative >= len(data) or relative + len(expected) <= 0:
            return native(start, data)
        require(relative >= 0 and data[relative:relative + len(expected)] == expected,
                "authored decoder bytes differ")
        prefix, failure = native(start, data[:relative]) if relative else ([], None)
        if failure:
            return prefix, failure
        seen.add(key)
        prefix.append(Instruction(address, expected, "authored unclassified observation", "possible-transfer"))
        remaining = data[relative + len(expected):]
        suffix, failure = native(address + len(expected), remaining) if remaining else ([], None)
        return prefix + suffix, failure

    def verify():
        require(seen == observations.keys(), "authored decoder observation omitted")

    return decode, verify


def reconstruction(raw):
    observations = {}
    for entry in _rows(raw):
        require(type(entry) is list and len(entry) == 4, "invalid authored decoder observation")
        file, section, address, encoded = entry
        valid_location = (
            (file, section, address) in {("a/fixture/rich", 3, 0x105),
                                        ("a/fixture/caller.o", 2, 0x85),
                                        ("a/fixture/caller.o", 5, 0)}
        )
        require(valid_location and type(section) is int and type(address) is int and
                encoded == "0f3f" and (file, section) not in observations,
                "invalid authored decoder observation")
        observations[file, section] = address
    seen = set()

    def decode(file, section, start, data):
        require(file in {"a/fixture/rich", "a/fixture/caller.o", "a/fixture/callees.o"}
                and 0 < section < 8 and 0 <= start < 0x200 and 0 < len(data) <= 0x180
                and start + len(data) <= 0x200, "outside authored decoder profile")
        key = file, section
        cursor = 0
        rows = []
        while cursor < len(data):
            va = start + cursor
            opcode = data[cursor]
            kind, destination, issue = None, None, None
            if va == observations.get(key):
                length = 2
                require(data[cursor:cursor + length] == b"\x0f\x3f", "authored decoder bytes differ")
                seen.add(key)
                kind = "possible-transfer"
            elif opcode in (0x90, 0xc3, 0xcc):
                length = 1
                kind = {0xc3: "return", 0xcc: "other-transfer"}.get(opcode)
            elif opcode in (0xe8, 0xe9) and len(data) - cursor >= 5:
                length = 5
                kind = "ordinary-direct-call" if opcode == 0xe8 else "direct-jump"
                destination = va + length + int.from_bytes(data[cursor + 1:cursor + length], "little", signed=True)
                if not 0 <= destination < 2**64:
                    destination, issue = None, "arithmetic-overflow"
            else:
                return rows, "undecoded-range"
            rows.append(Instruction(va, data[cursor:cursor + length], "authored fixture", kind, destination, issue))
            cursor += length
        return rows, None

    def verify():
        require(seen == observations.keys(), "authored decoder observation omitted")

    return decode, verify
