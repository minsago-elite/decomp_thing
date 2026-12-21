"""Drive both development readers on authored native files."""

from pathlib import Path
from shutil import which

from oracle.call_pairs.same_link_source.__main__ import _image_document
from oracle.call_pairs.same_link_source.canonical import aid
from oracle.call_pairs.same_link_source.dwarf import inspect as inspect_dwarf
from oracle.call_pairs.same_link_source.elf import Elf, ProjectedBytes
from oracle.call_pairs.same_link_source.inputs import POLICY
from oracle.call_pairs.same_link_source.machine import contributions, inspect, listing_rows
from oracle.call_pairs.same_link_source.recon_elf import ReconstructionElf
from oracle.call_pairs.same_link_source.reconcile import census, coordinate, reconcile
from oracle.call_pairs.same_link_source.reconstruction import reconstruct

from .fixtures import build

SUBJECT = ["fixture", "adjacent"]
ELFS = ("rich", "stripped", "caller.o", "callees.o")


def run(files, mode, *, named_caller=b"A"):
    engine, tool, reader, pair = {
        "producer": ("gnu", "objdump", Elf, reconcile),
        "reconstruction": ("nasm", "ndisasm", ReconstructionElf, reconstruct),
    }[mode]
    paths = {name: aid("fixture/" + name) for name in files}
    images = {name: reader.full(files[name], paths[name]) for name in ELFS}
    places = contributions(images, files["link.map"])
    image = _image_document(SUBJECT, images, places)
    dwarf_inputs = [paths["rich"], aid("source/image.json")]
    rows, facts, coverage, gaps, errors, _ = inspect_dwarf(
        images["rich"], files["rich"], mode == "reconstruction", named_caller, dwarf_inputs)
    typed = census(SUBJECT, "dwarf", POLICY, POLICY, POLICY, dwarf_inputs, rows, coverage, gaps, errors)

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
    listings = {name: listing_rows(projected[name], files[name[:-2] + ".lst"], files[name[:-2] + ".s"])
                for name in ("caller.o", "callees.o")}
    machine_inputs = sorted(paths.values())
    scratch = Path("build/tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    observed = inspect(projected, contributions(projected, files["link.map"]), listings, engine, which(tool),
                       scratch, named_caller, machine_inputs)
    machine = census(SUBJECT, "machine", POLICY, POLICY, POLICY, machine_inputs, observed.rows, observed.coverage,
                     observed.gaps, observed.errors)

    def covered(row, proof):
        for field in ("instruction", "return"):
            address = coordinate(row, "dwarf", field)
            if address is None:
                continue
            start, end = proof.extent
            if field == "instruction":
                if not (start <= address < end and any(
                        point <= address < insn.end for point, insn in observed.boundaries.items())):
                    return False
            elif not (start < address <= end and any(
                    start <= point < address <= insn.end and
                    (point < address < insn.end or address in observed.boundaries)
                    for point, insn in observed.boundaries.items())):
                return False
        return True

    return image, typed, machine, *pair(SUBJECT, typed, machine, facts | observed.facts,
                                        base=int(image["imageBase"], 16), covered=covered)


def both(**options):
    files, _ = build(**options)
    return run(files, "producer"), run(files, "reconstruction")
