"""Export only predeclared authored source inputs and their checked fixture graph."""

import argparse
from pathlib import Path

from oracle.call_pairs.same_link_source.canonical import aid, canonical, digest, identity, require, source_id
from oracle.call_pairs.same_link_source.graph import Graph
from oracle.call_pairs.same_link_source.inputs import POLICY, private_path

from .fixtures import build
from .harness import run
from .scenarios import SCENARIOS

CASES = {
    "adjacent": {},
    "excluded": {},
    "native-swap": {},
    "native-ownerless": {},
    "target-excluded": {},
    "no-pair": {"possible": True, "no_pair_opcode": b"\xff\xd0", "sites": [{"ret": 0x105, "origin": "B"}]},
    "no-pair-gap": {"possible": True, "no_pair_opcode": b"\xff\xd0", "sites": [{"ret": 0x105, "origin": "B"}],
                    "omit_listing_offsets": (0x84,)},
    "swapped-targets": SCENARIOS["swapped-targets"],
    "only-second": SCENARIOS["only-second"],
    "empty-typed": SCENARIOS["empty-typed"],
    "addrx-unresolved": SCENARIOS["addrx-unresolved"],
    "conflict-instruction": SCENARIOS["conflict-instruction"],
    "conflict-return": SCENARIOS["conflict-return"],
    "failed-after-second": SCENARIOS["failed-after-second"],
    "unknown-owner": {"extra_symbols": (("alias", 0x80, 0x8b, 3),)},
}

ROLES = {"rich": "rich-elf", "stripped": "stripped-elf", "link.map": "link-map"}
SUFFIX_ROLES = {".o": "object", ".lst": "listing", ".s": "assembly"}


def export(case, output):
    subject = ["fixture", case]
    files, _ = build(selected_geometry=True, **CASES[case])
    primary = run(files, "producer", subject=subject)
    secondary = run(files, "reconstruction", subject=subject)
    require(canonical(primary) == canonical(secondary), "authored source reconstruction differs")
    image, dwarf, machine, edges, groups, dispositions = primary
    graph = Graph()
    raw = {}
    for name, data in sorted(files.items()):
        path = "fixture/" + name
        role = ROLES[name] if name in ROLES else SUFFIX_ROLES[Path(name).suffix]
        graph.add(path, data, role)
        raw[path] = data
    image_path = "source/image.json"
    raw[image_path] = canonical(image)
    graph.add(image_path, raw[image_path], "image-mapping",
              [aid("fixture/" + name) for name in ("rich", "stripped", "caller.o", "callees.o", "link.map")])

    def bind(role, kind, filename):
        path = f"fixture/reader/{role}.py"
        raw[path] = Path(filename).read_bytes()
        key = graph.add(path, raw[path], "producer-file" if role == "producer" else "reader-file")
        graph.identity(role, kind, f"authored/{role}", "1", [key])
        return identity(graph.identities[role], graph.artifacts)

    producer = bind("producer", "producer", "tests/oracle/same_link_source/harness.py")
    sources = {}
    for role, name, doc in (("dwarf", "dwarf-reader", dwarf), ("machine", "machine-decoder", machine)):
        reader = bind(role, name, f"oracle/call_pairs/same_link_source/{role}.py")
        doc = doc | {"readerSha256": reader, "producerSha256": producer}
        path = f"source/{role}.json"
        raw[path] = canonical(doc)
        artifact = graph.add(path, raw[path], role + "-census", doc["inputs"])
        sources[role] = {"artifact": artifact, "reader": role, "producer": "producer", "role": role,
                         "id": source_id(subject, reader, producer, POLICY, role, raw[path])}
    graph.verify()
    # The Kotlin source actor authorizes and adds its exact function oracle before
    # sealing this graph. Recovery material does not exist in this subprocess.
    raw["source/binding.json"] = canonical({
        "schemaVersion": 1, "provider": "call-pair-same-link-fixture-source-v1",
        "subject": subject, "policySha256": POLICY, "image": aid(image_path), **sources,
        "artifacts": sorted(graph.artifacts.values(), key=lambda item: item["path"]),
        "identities": sorted(graph.identities.values(), key=lambda item: item["id"]),
        "associations": edges, "groups": groups, "dispositions": dispositions,
    })
    output.mkdir(mode=0o700)
    for path, data in raw.items():
        file = output / path
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with file.open("xb") as handle:
            handle.write(data)
    return digest(raw["source/binding.json"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=sorted(CASES))
    parser.add_argument("output", type=private_path)
    args = parser.parse_args()
    print(export(args.case, args.output))


if __name__ == "__main__":
    main()
