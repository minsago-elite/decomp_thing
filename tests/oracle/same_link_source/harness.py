"""Drive both development readers on authored native files."""

from pathlib import Path
from shutil import which
from functools import partial

from oracle.call_pairs.same_link_source.__main__ import _image_document
from oracle.call_pairs.same_link_source.canonical import aid
from oracle.call_pairs.same_link_source import dwarf, machine as primary_machine, recon_dwarf, recon_machine
from oracle.call_pairs.same_link_source.decoder import gnu_prefix
from oracle.call_pairs.same_link_source.elf import Elf, ProjectedBytes
from oracle.call_pairs.same_link_source.inputs import POLICY
from oracle.call_pairs.same_link_source.recon_decode import nasm_prefix
from oracle.call_pairs.same_link_source.recon_elf import ReconstructionElf
from oracle.call_pairs.same_link_source.reconcile import census, reconcile
from oracle.call_pairs.same_link_source.reconstruction import reconstruct

from .fixtures import build

SUBJECT = ["fixture", "adjacent"]
ELFS = ("rich", "stripped", "caller.o", "callees.o")
REGISTRATION = dwarf.RegisteredUnits(b"a", b"b", None)


def run(files, mode, *, named_caller=b"A", subject=SUBJECT):
    prefix, tool, reader, machine_reader, pair = {
        "producer": (gnu_prefix, "objdump", Elf, primary_machine, reconcile),
        "reconstruction": (nasm_prefix, "ndisasm", ReconstructionElf, recon_machine, reconstruct),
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
    typed = census(subject, "dwarf", POLICY, POLICY, POLICY, dwarf_inputs, rows, coverage, gaps, errors)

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
    scratch = Path("build/tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    decoder = partial(prefix, which(tool), scratch=scratch)
    observed = machine_reader.inspect(projected, machine_reader.contributions(projected, files["link.map"]),
                                      listings, decoder, named_caller, machine_inputs)
    machine = census(subject, "machine", POLICY, POLICY, POLICY, machine_inputs, observed.rows, observed.coverage,
                     observed.gaps, observed.errors)

    return image, typed, machine, *pair(subject, typed, machine, facts | observed.facts,
                                        base=int(image["imageBase"], 16),
                                        covered=partial(machine_reader.covered, observed.boundaries))


def both(**options):
    files, _ = build(**options)
    return run(files, "producer"), run(files, "reconstruction")
