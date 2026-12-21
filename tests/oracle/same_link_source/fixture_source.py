"""Regenerate the portable test-only source and stripped recovery inputs."""

import argparse
import json
from pathlib import Path

from oracle.call_pairs.same_link_source.canonical import aid, canonical, digest, require, source_id
from oracle.call_pairs.same_link_source import dwarf, recon_dwarf
from oracle.call_pairs.same_link_source.elf import Elf
from oracle.call_pairs.same_link_source.recon_elf import ReconstructionElf
from oracle.call_pairs.same_link_source.inputs import POLICY, private_path

from .fixtures import build
from .harness import normalized, role_graph, run
from .scenarios import SCENARIOS

NO_PAIR = {"possible": True, "sites": [{"ret": 0x105, "origin": "B"}]}
CASES = {
    "adjacent": {},
    "excluded": {},
    "native-swap": {},
    "native-ownerless": {},
    "target-excluded": {},
    "caller-missing": {},
    "target-missing": {},
    "no-pair": NO_PAIR,
    "no-pair-gap": NO_PAIR | {"split_contribution": True},
    "no-pair-failed": NO_PAIR | {"failed_possible": True},
    "swapped-targets": SCENARIOS["swapped-targets"],
    "only-second": SCENARIOS["only-second"],
    "empty-typed": SCENARIOS["empty-typed"],
    "addrx-unresolved": SCENARIOS["addrx-unresolved"],
    "conflict-instruction": SCENARIOS["conflict-instruction"],
    "conflict-return": SCENARIOS["conflict-return"],
    "failed-after-second": SCENARIOS["failed-after-second"],
    "unknown-owner": {"extra_symbols": (("alias", 0x80, 0x8b, 3),)},
}
ROOT = Path("src/test/resources/oracle/structural/same-link-source")

ROLES = {"rich": "rich-elf", "stripped": "stripped-elf", "link.map": "link-map",
         "unclassified.json": "inspection-evidence"}
SUFFIX_ROLES = {".o": "object", ".lst": "listing", ".s": "assembly"}


def expected_functions(case):
    moved = case == "addrx-unresolved"
    return {
        id_: {"die": ["dwarf", 1, unit, start, 46], "symbol": ["elf-symbol", "a/fixture/rich", 6 if moved else 5, index],
              "rva": rva, "endRva": end, "name": name}
        for index, (id_, name, unit, start, rva, end) in enumerate([
            ("oa", "A", "0x0", "0x14" if moved else "0x10", "0x80", "0x10b"),
            ("ob", "B", "0x80", "0x90", "0x160", "0x161"),
            ("oc", "C", "0x80", "0xa0", "0x180", "0x181"),
        ], 1)
    }


def verify_functions(raw, claims, mode, *, failed=False):
    reader = Elf if mode == "producer" else ReconstructionElf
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
    symbols = list(elf.symbols())
    base = min(segment.address for segment in elf.loads if segment.memory)
    for claim in claims.values():
        locator = claim["die"]
        die = nodes.get(int(locator[3], 16))
        require(die is not None and die.locator == locator, "stale fixture DIE locator")
        symbol = next((item for item in symbols if [item.table, item.index] == claim["symbol"][2:]), None)
        require(symbol is not None and claim["symbol"][:2] == ["elf-symbol", elf.file] and
                (symbol.kind, symbol.binding, symbol.visibility, symbol.name) == (2, 1, 0, claim["name"].encode()),
                "stale fixture symbol reference")
        require((symbol.address - base, symbol.address + symbol.size - base) ==
                (int(claim["rva"], 16), int(claim["endRva"], 16)), "stale fixture symbol extent")
        where = elf.sections[symbol.section]
        require(where.executable and elf.mapped(symbol.address, symbol.size, executable=True) ==
                where.offset + symbol.address - where.address, "fixture symbol outside executable bytes")
        unit = owners[int(locator[3], 16)]
        resolve = dwarf.value_for if mode == "producer" else recon_dwarf.resolve
        attributes = {attr.code: resolve(attr, unit, nodes, sections) for attr in die.attrs}
        require(die.parent == int(unit.nodes[0].locator[3], 16) and
                attributes[dwarf.A("name")] == ("string-bytes", symbol.name.hex()) and
                attributes[dwarf.A("external")] == ("flag", True) and
                int(attributes[dwarf.A("low_pc")][1], 16) == symbol.address and
                int(attributes[dwarf.A("high_pc")][1], 16) == symbol.size, "fixture DIE does not match symbol")


def _artifacts(graph):
    return sorted(graph.artifacts.values(), key=lambda item: item["path"])


def _identities(graph):
    return sorted(graph.identities.values(), key=lambda item: item["id"])


def source_document(case, files, reading, roles):
    subject = ["fixture", case]
    image, typed, machine, edges, groups, dispositions = reading
    raw = {"fixture/" + name: data for name, data in files.items()}
    graph = type(roles)(artifacts=roles.artifacts.copy(), identities=roles.identities.copy())
    for name, data in files.items():
        role = ROLES[name] if name in ROLES else SUFFIX_ROLES[Path(name).suffix]
        graph.add("fixture/" + name, data, role)
    path = "source/image.json"
    raw[path] = canonical(image)
    image_id = graph.add(path, raw[path], "image-mapping",
                         [aid("fixture/" + name) for name in ("rich", "stripped", "caller.o", "callees.o", "link.map")])
    sources = {}
    for role, document in (("dwarf", typed), ("machine", machine)):
        path = f"source/{role}.json"
        raw[path] = canonical(document)
        artifact = graph.add(path, raw[path], role + "-census", document["inputs"])
        sources[role] = {"artifact": artifact, "reader": role, "producer": "producer", "role": role,
                         "id": source_id(subject, document["readerSha256"], document["producerSha256"],
                                         POLICY, role, raw[path])}
    graph.verify()
    return raw, {
        "schemaVersion": 1, "provider": "call-pair-same-link-fixture-source-v1",
        "subject": subject, "policySha256": POLICY, "image": image_id, **sources,
        "artifacts": [artifact for artifact in _artifacts(graph) if artifact["id"] not in roles.artifacts],
        "associations": edges, "groups": groups, "dispositions": dispositions,
    }


def _write_rows(data):
    """Keep top-level fields and list entries individually readable."""
    result = []
    for key, value in sorted(data.items()):
        encoded_key = json.dumps(key)
        if isinstance(value, list) and value:
            entries = ",\n".join("    " + canonical(row).decode().rstrip("\n") for row in value)
            result.append(f"  {encoded_key}: [\n{entries}\n  ]")
        else:
            result.append(f"  {encoded_key}: {canonical(value).decode().rstrip(chr(10))}")
    return ("{\n" + ",\n".join(result) + "\n}\n").encode()


def resources(*, check_gnu=False):
    result = {}
    source_blobs, recovery_blobs, recovery_cases = {}, {}, {}
    modes = {mode: role_graph(mode) for mode in ("producer", "reconstruction")}
    for mode, graph in modes.items():
        result[f"source/{mode}-roles.json"] = _write_rows({"artifacts": _artifacts(graph), "identities": _identities(graph)})

    def register(blobs, data):
        key = digest(data)
        if key not in blobs:
            hex_bytes = data.hex()
            blobs[key] = [hex_bytes[i:i + 96] for i in range(0, len(hex_bytes), 96)]
        return key

    for case, options in CASES.items():
        files, _ = build(selected_geometry=True, **options)
        subject = ["fixture", case]
        claims = expected_functions(case)
        readings = {}
        for mode, roles in modes.items():
            verify_functions(files["rich"], claims, mode, failed=case == "failed-after-second")
            readings[mode] = run(files, mode, subject=subject, commitments=roles, check_gnu=check_gnu)
        primary, secondary = readings.values()
        require(normalized(primary) == normalized(secondary), "authored source reconstruction differs")
        raw, binding = source_document(case, files, primary, modes["producer"])
        secondary_raw, secondary_binding = source_document(case, files, secondary, modes["reconstruction"])
        for role in ("image", "dwarf", "machine"):
            result[f"source/{case}.{role}.json"] = _write_rows(json.loads(raw[f"source/{role}.json"]))
        result[f"source/{case}.json"] = _write_rows({
            "files": {path: register(source_blobs, data) for path, data in sorted(raw.items())
                      if path.startswith("fixture/")},
            "functions": claims,
            **binding,
            "reconstruction": {"commitment": digest(canonical(secondary_binding)),
                               "dwarf": secondary_binding["dwarf"], "machine": secondary_binding["machine"],
                               "typedSha256": digest(secondary_raw["source/dwarf.json"]),
                               "machineSha256": digest(secondary_raw["source/machine.json"])},
        })
        recovery_cases[case] = {
            "inputSha256": register(recovery_blobs, files["stripped"]),
            "sites": [[0x105, 0x180]] if case.startswith("no-pair") else
                     [[0x100, 0x180], [0x105, 0x160]] if case == "native-swap" else [[0x100, 0x160], [0x105, 0x180]],
            "owner": None if case == "native-ownerless" else 0x80,
        }
    result["source/material.json"] = _write_rows(source_blobs)
    result["recovery/stripped.json"] = _write_rows(recovery_blobs)
    result["recovery/cases.json"] = _write_rows(recovery_cases)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=private_path)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    for path, data in resources(check_gnu=True).items():
        file = args.output / path
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with file.open("xb") as handle:
            handle.write(data)


if __name__ == "__main__":
    main()
