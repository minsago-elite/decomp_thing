"""Drive both development readers on authored native files."""

from functools import partial
from importlib.metadata import distribution
from pathlib import Path
from shutil import which

import elftools

from oracle.call_pairs.same_link_source.__main__ import KINDS, MODULE, _image_document, reader_sources
from oracle.call_pairs.same_link_source.canonical import aid, identity, require
from oracle.call_pairs.same_link_source import dwarf, machine as primary_machine, recon_dwarf, recon_machine
from oracle.call_pairs.same_link_source.decoder import gnu_prefix
from oracle.call_pairs.same_link_source.elf import Elf, ProjectedBytes
from oracle.call_pairs.same_link_source.graph import Graph
from oracle.call_pairs.same_link_source.inputs import POLICY
from oracle.call_pairs.same_link_source.recon_elf import ReconstructionElf
from oracle.call_pairs.same_link_source.reconcile import census, reconcile
from oracle.call_pairs.same_link_source.reconstruction import reconstruct

from . import fixture_decode
from .fixtures import build

SUBJECT = ["fixture", "adjacent"]
ELFS = ("rich", "stripped", "caller.o", "callees.o")
REGISTRATION = dwarf.RegisteredUnits(b"a", b"b", None)
HELPERS = Path("tests/oracle/same_link_source")


def role_graph(mode):
    graph = Graph()
    readers = reader_sources(mode)
    if mode == "reconstruction":
        readers["machine"].remove("recon_decode.py")
    paths = {role: {MODULE / file for file in filenames} for role, filenames in readers.items()}
    paths["machine"].add(HELPERS / "fixture_decode.py")
    for role in ("elf", "dwarf"):
        paths[role].add(HELPERS / "function_evidence.py")
    paths["producer"] = set.union(*paths.values(), {
        HELPERS / name for name in ("__init__.py", "elfbuild.py", "fixture_source.py",
                                    "fixtures.py", "harness.py", "scenarios.py")
    }, {MODULE / name for name in ("__main__.py", "graph.py", "inputs.py")})
    if mode == "reconstruction":
        paths["producer"].add(MODULE / "reconstruction.py")
    library = distribution("pyelftools")
    require(library.version == "0.33", "unexpected authored pyelftools version")
    package = Path(elftools.__file__).resolve().parent
    dependencies = sorted(package.rglob("*.py"))
    require(dependencies, "missing authored pyelftools files")
    for role, files in sorted(paths.items()):
        prefix = "producer" if role == "producer" else f"reader/{role}"
        artifact_role = "producer-file" if role == "producer" else "reader-file"
        keys = [graph.add(prefix + "/" + path.as_posix(), path.read_bytes(), artifact_role) for path in sorted(files)]
        if mode == "reconstruction" or role in {"dwarf", "producer"}:
            keys.extend(graph.add(f"{prefix}/python/elftools/{path.relative_to(package).as_posix()}",
                                  path.read_bytes(), artifact_role)
                        for path in dependencies)
        graph.identity(role, KINDS[role], f"authored/{mode}/{role}", "fixture-v1 pyelftools 0.33", keys)
    return graph


def run(files, mode, *, named_caller=b"A", subject=SUBJECT, commitments=None, check_gnu=False):
    roles = commitments if commitments is not None else role_graph(mode)
    identity_hashes = {role: identity(specification, roles.artifacts) for role, specification in roles.identities.items()}
    reader, machine_reader, pair = {
        "producer": (Elf, primary_machine, reconcile),
        "reconstruction": (ReconstructionElf, recon_machine, reconstruct),
    }[mode]
    paths = {name: aid("fixture/" + name) for name in files}
    images = {name: reader.full(files[name], paths[name]) for name in ELFS}
    places = machine_reader.contributions(images, files["link.map"])
    image = _image_document(subject, images, places)
    dwarf_inputs = [paths["rich"], aid("source/image.json")]
    if mode == "producer":
        rows, facts, coverage, gaps, errors, _ = dwarf.inspect(images["rich"], named_caller, dwarf_inputs, REGISTRATION)
    else:
        rows, facts, coverage, gaps, errors, _ = recon_dwarf.inspect(
            images["rich"], files["rich"], named_caller, dwarf_inputs, REGISTRATION)
    typed = census(subject, "dwarf", identity_hashes["dwarf"], identity_hashes["producer"], POLICY,
                   dwarf_inputs, rows, coverage, gaps, errors)

    projected = {}
    for name, elf in images.items():
        removable = sorted((section.offset, section.offset + section.size) for section in elf.sections
                           if section.size and section.name.startswith(b".debug"))
        cursor, allowed = 0, []
        for lower, upper in removable:
            if cursor < lower:
                allowed.append([cursor, lower])
            cursor = upper
        if cursor < len(files[name]):
            allowed.append([cursor, len(files[name])])
        view = ProjectedBytes.from_bytes(files[name], allowed)
        projected[name] = reader(view, paths[name])
    listings = {name: machine_reader.listing_rows(projected[name], files[name[:-2] + ".lst"], files[name[:-2] + ".s"])
                for name in ("caller.o", "callees.o")}
    machine_inputs = sorted(paths.values())
    raw = files.get("unclassified.json")
    if mode == "producer":
        decoder, verify_decoder = fixture_decode.producer(fixture_decode.bounded_primary, raw)
        if check_gnu:
            scratch = Path("build/tmp")
            scratch.mkdir(parents=True, exist_ok=True)
            executable = which("objdump")
            require(executable is not None, "missing GNU objdump for authored cross-check")
            gnu, verify_gnu = fixture_decode.producer(partial(gnu_prefix, executable, scratch=scratch), raw)
            authored = decoder
            verify_authored = verify_decoder

            def decoder(*args):
                actual, status = authored(*args)
                reference, reference_status = gnu(*args)
                signature = lambda rows: [(row.address, row.raw, row.kind, row.target, row.issue) for row in rows]
                if (signature(actual), status) != (signature(reference), reference_status):
                    raise AssertionError("GNU objdump and bounded producer differ on authored bytes")
                return actual, status

            def verify_decoder():
                verify_authored()
                verify_gnu()
    else:
        decoder, verify_decoder = fixture_decode.reconstruction(raw)
    observed = machine_reader.inspect(projected, machine_reader.contributions(projected, files["link.map"]),
                                      listings, decoder, named_caller, machine_inputs)
    verify_decoder()
    machine = census(subject, "machine", identity_hashes["machine"], identity_hashes["producer"], POLICY,
                     machine_inputs, observed.rows, observed.coverage, observed.gaps, observed.errors)

    return image, typed, machine, *pair(subject, typed, machine, facts | observed.facts,
                                        base=int(image["imageBase"], 16),
                                        covered=partial(machine_reader.covered, observed.boundaries))


def normalized(reading):
    image, dwarf_doc, machine_doc, *rest = reading
    return (image, dwarf_doc | {"readerSha256": "dwarf", "producerSha256": "producer"},
            machine_doc | {"readerSha256": "machine", "producerSha256": "producer"}, *rest)


def both(**options):
    files, _ = build(**options)
    return normalized(run(files, "producer", check_gnu=True)), normalized(run(files, "reconstruction"))
