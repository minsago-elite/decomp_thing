"""Offline, frozen-attachment same-link development inspection."""

import argparse
import importlib.metadata
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from .canonical import aid, canonical, digest, identity, off, parse, require, source_id
from .dwarf import inspect as inspect_dwarf
from .elf import Elf, ProjectedBytes, relocation_key
from .graph import ATTESTATIONS, CHECKS, history_graph
from .history import CONTROL, OBSERVED, PACKAGES, PROFILE, comparisons, policies, verify_history
from .inputs import BASE, CELLS, INVENTORIES, POLICY, HistoricalInputs, private_path, read_regular
from .machine import bounds_metadata, contributions, inspect as inspect_machine, listing_rows
from .reconcile import census
from .reconstruction import reconstruct
from .recon_elf import ReconstructionElf

HERE = Path(__file__).resolve().parent
CHECKOUT = HERE.parents[2]
MODULE = HERE.relative_to(CHECKOUT)
TOOLS = {"producer": "objdump", "reconstruction": "ndisasm"}
KINDS = {"producer": "producer", "elf": "elf-reader", "dwarf": "dwarf-reader",
         "machine": "machine-decoder"}


def _command(argv):
    return subprocess.run(argv, check=True, capture_output=True, timeout=20,
                          env={**os.environ, "LC_ALL": "C"}).stdout


def _native_files(executable):
    stdout = _command(["ldd", str(executable)]).decode("utf-8")
    return {Path(word).resolve() for line in stdout.splitlines() for word in line.split()
            if word.startswith("/")} | {Path(executable).resolve()}


def _commitment_files(paths, prefix):
    result = {}
    ordered = sorted(paths, key=lambda p: (p.name, str(p)))
    for ordinal, path in enumerate(ordered):
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", path.name)
        result[f"{prefix}/{ordinal:04d}-{safe}"] = path.read_bytes()
    return result


def environment(mode):
    binary = shutil.which(TOOLS[mode])
    require(binary is not None and not Path(binary).resolve().is_relative_to(CHECKOUT),
            "missing trusted host decoder")
    engine = "gnu" if mode == "producer" else "nasm"
    revision = _command(["git", "rev-parse", "HEAD"]).decode().strip()
    require(not _command(["git", "status", "--porcelain", "--", str(MODULE)]).strip(),
            "inspection implementation must be committed")
    tracked_sources = _command(["git", "ls-files", str(MODULE)]).decode().splitlines()
    sources = {CHECKOUT / file for file in tracked_sources if file.endswith(".py")}
    banner = subprocess.run([binary, "--version" if engine == "gnu" else "-v"], check=True,
                            capture_output=True, timeout=15)
    version = (banner.stdout or banner.stderr).decode().splitlines()[0]
    pyversion = sys.version.replace("\n", " ")
    runtime = _native_files(sys.executable)
    deps = importlib.metadata.distribution("pyelftools")
    python_files = {Path(deps.locate_file(file)).resolve() for file in deps.files
                    if str(file).endswith((".py", ".dist-info/METADATA"))}
    roles = {}
    for role, kind in KINDS.items():
        prefix = "producer" if role == "producer" else f"reader/{role}"
        file_paths = sources if role == "producer" else {HERE / {
            "elf": "elf.py", "dwarf": "dwarf.py", "machine": "machine.py",
        }[role]}
        role_runtime = runtime | ({HERE / "decoder.py"} | _native_files(binary) if role == "machine" else set())
        if role == "dwarf":
            role_runtime |= python_files
        detail = version if role == "machine" else f"{revision} CPython {pyversion}"
        if role == "dwarf":
            detail += f" pyelftools {deps.version}"
        roles[role] = {"kind": kind, "name": mode + "/" + role, "version": detail,
                       "files": _commitment_files(file_paths | role_runtime, prefix)}
    return revision, binary, engine, roles


def _evidence_map(graph, work, base, external, signed, diagnostics):
    measured = [work[key] for key in ("rich", "stripped", "caller.o", "callees.o", "link.map")]
    machine = [*measured, *(work[key] for key in ("caller.s", "callees.s", "caller.lst", "callees.lst")),
               external["ranges"]]
    typed = [work["rich"], external["scope"], aid("source/image.json")]
    mapping = [*measured, external["scope"]]
    source = [aid("source/dwarf.json"), aid("source/machine.json")]
    return {
        "inspection": {"image": sorted(mapping), "dwarf": sorted(typed), "machine": sorted(machine)},
        "checks": {
            "expectations": sorted([*external.values(), *base.values()]),
            "graph": sorted(graph.artifacts),
            **{check: sorted(diagnostics) for check in CHECKS if check.startswith("capture-")
               or check in ("twin", "rebuild")},
            "mapping": sorted(mapping),
            "dwarf-census": sorted(typed),
            "machine-census": sorted(machine),
            "association": sorted(set(typed + machine + source)),
            "conservation": sorted(source),
        },
        "attestations": {
            "signed-inputs": sorted([*signed, base[PACKAGES], base[PROFILE]]),
            "local-provenance": sorted([external["receipt"], external["inventory"], *base.values()]),
            "compiler-lineage": sorted([base[CONTROL], base[OBSERVED]]),
            "decoder-lineage": sorted(set(graph.identities["machine"]["files"] +
                                         graph.identities["dwarf"]["files"])),
            **{kind: [] for kind in ATTESTATIONS if kind not in
               ("signed-inputs", "local-provenance", "compiler-lineage", "decoder-lineage")},
        },
    }


def _frozen_mode(mode, context):
    inputs, base, lock, profile, _, effective, observed = context
    revision, binary, engine, roles = environment(mode)
    graphs = {}
    for cell in CELLS:
        values = history_graph(inputs, cell, base, lock, profile, effective[cell, "measured"], observed, roles)
        graph, _, work, base_ids, external, signed, diagnostics = values
        evidence = _evidence_map(graph, work, base_ids, external, signed, diagnostics)
        graphs[cell] = (values, evidence)
    frozen = {
        "revision": revision, "mode": mode, "elfRanges": inputs.ranges,
        "cells": {cell: {"identities": values[0].identities, "artifactExpectations": values[0].artifacts,
                         "evidence": evidence, "missingLinkInputs": sorted(values[0].missing_link_inputs),
                         "comparisonKeys": {key: key if row["role"] not in ("reader-file", "producer-file")
                                            else "provenance/" + row["path"]
                                            for key, row in values[0].artifacts.items()}}
                  for cell, (values, evidence) in graphs.items()},
    }
    return frozen, graphs, binary, engine


def _context(root, scratch):
    inputs = HistoricalInputs.read(root)
    base = policies()
    return inputs, base, *verify_history(inputs, base, scratch)


def _unrestricted(images, work, reader):
    return {name: reader.full(raw, work[name]) for name, raw in images.items()}


def _image_document(subject, images, places):
    rich, stripped = images["rich"], images["stripped"]
    require(rich.kind in (2, 3) and rich.kind == stripped.kind, "mapping-mismatch")
    base = min(p.address for p in rich.loads if p.memory)
    require(base == min(p.address for p in stripped.loads if p.memory), "mapping-mismatch")
    rows, unknown = [], []
    for elf in (rich, stripped):
        parsed, unparsed = elf.relocations()
        rows.extend(parsed)
        unknown.extend(unparsed)
    sections = []
    for name, elf in images.items():
        selected = [s for s in elf.sections if s.flags & 2]
        if name not in ("rich", "stripped"):
            selected += [s for s in elf.sections if s.type in (2, 3)
                         or s.type in (4, 9, 19) and s.info < len(elf.sections)
                         and elf.sections[s.info].executable]
        sections.extend(elf.section_rows(selected))
    return {"schemaVersion": 1, "provider": "call-pair-same-link-image-v1", "subject": subject,
            "rich": rich.file, "stripped": stripped.file, "elfType": {2: "ET_EXEC", 3: "ET_DYN"}[rich.kind],
            "imageBase": off(base), "loadBias": "0x0", "richHeaders": rich.header_rows(),
            "strippedHeaders": stripped.header_rows(),
            "sections": sorted(sections, key=lambda row: (row["file"], row["index"])),
            "placements": sorted(({"object": images[p.name].file, "inputSection": p.source,
                                    "outputSection": p.output, "start": off(p.start), "size": off(p.size),
                                    "mapLine": p.line} for p in places),
                                  key=lambda row: (row["object"], row["inputSection"], row["outputSection"],
                                                   int(row["start"], 16), int(row["size"], 16), row["mapLine"])),
            "finalRelocations": sorted(rows, key=relocation_key),
            "unboundedRelocations": sorted(unknown, key=relocation_key)}


def _run_cell(context, values, evidence, cell, mode, binary, engine, scratch):
    from .reconcile import coordinate, reconcile
    inputs, _, _, _, control, _, _ = context
    graph, header, work, _, _, _, _ = values
    subject = ["measured", header["attemptId"]]
    prefix = f"{cell}/measured/work/"
    images_raw = {name: inputs.tree("original", "acceptance/" + prefix + name)
                  for name in ("rich", "stripped", "caller.o", "callees.o")}
    reader = Elf if mode == "producer" else ReconstructionElf
    full = _unrestricted(images_raw, work, reader)
    map_bytes = inputs.tree("original", "acceptance/" + prefix + "link.map")
    scope = inputs.scope[cell]
    geometry, loads = bounds_metadata(full)
    require(geometry == scope["executables"] and loads == scope["linkedLoads"], "independent ELF scope differs")
    places = contributions(full, map_bytes)
    require([[p.line, p.name, p.source, p.output, p.start, p.size] for p in places] == scope["contributions"],
            "independent placement scope differs")
    image = _image_document(subject, full, places)
    image_raw = canonical(image)
    header["image"] = graph.add("source/image.json", image_raw, "image-mapping",
                                evidence["inspection"]["image"], 6)
    graph.schema_step("inspect-image", "producer", [], None, None)
    producer = identity(graph.identities["producer"], graph.artifacts)
    named = control["caller"]["name"].encode()
    dwarf_inputs = evidence["inspection"]["dwarf"]
    rows, facts, coverage, gaps, errors, units = inspect_dwarf(
        full["rich"], images_raw["rich"], mode == "reconstruction", named, dwarf_inputs)
    require(full["rich"].named(b".debug_info").index == scope["debugInfoIndex"], "DWARF section differs")
    dwarf_units_match = units == scope["units"]
    if not dwarf_units_match and not errors:
        errors.append({"range": None, "reason": "inspection-failed", "evidence": dwarf_inputs})
    typed = census(subject, "dwarf", identity(graph.identities["dwarf"], graph.artifacts), producer,
                   POLICY, dwarf_inputs, rows, coverage, gaps, errors)
    machine_inputs = evidence["inspection"]["machine"]
    projected = {}
    for name, raw in images_raw.items():
        bounds = inputs.ranges[prefix + name]
        debug = {section.index for section in full[name].sections
                 if section.name.startswith((b".debug", b".zdebug", b".gnu_debug"))}
        forbidden = [section for section in full[name].sections if section.index in debug
                     or section.type in (4, 9, 19) and section.info in debug]
        require(all(end <= section.offset or section.offset + section.size <= start
                    for section in forbidden if section.size
                    for start, end in bounds), "unauthorized-access")
        projected[name] = reader(ProjectedBytes.from_bytes(raw, bounds), work[name])
    listings = {name: listing_rows(
        projected[name], *(inputs.tree("original", "acceptance/" + prefix + name.removesuffix(".o") + suffix)
                           for suffix in (".lst", ".s")))
        for name in ("caller.o", "callees.o")}
    machine_places = contributions(projected, map_bytes)
    machine_result = inspect_machine(projected, machine_places, listings, engine, binary, scratch, named, machine_inputs)
    machine = census(subject, "machine", identity(graph.identities["machine"], graph.artifacts), producer,
                     POLICY, machine_inputs, machine_result.rows, machine_result.coverage, machine_result.gaps,
                     machine_result.errors)

    def covered(row, checked):
        start, end = checked.extent
        verified = machine_result.boundaries
        for kind in ("instruction", "return"):
            target = coordinate(row, "dwarf", kind)
            if target is None:
                continue
            if kind == "instruction":
                matches = [ins for p, ins in verified.items() if start <= target < end and p <= target < ins.end]
            else:
                matches = [ins for p, ins in verified.items() if start < target <= end and p < target <= ins.end
                           and (target in verified or target < ins.end)]
            if len(matches) != 1:
                return False
        return True

    for index, role, data in ((7, "dwarf", typed), (8, "machine", machine)):
        raw = canonical(data)
        artifact = graph.add(f"source/{role}.json", raw, role + "-census", data["inputs"], index)
        status = "complete" if data["status"] == "complete" else "failed"
        graph.schema_step("inspect-" + role, "producer", [], None, None, status,
                          () if status == "complete" else ("inspection-failed",))
        header[role] = {"artifact": artifact,
                        "id": source_id(subject, data["readerSha256"], producer, POLICY, role, raw),
                        "reader": role, "producer": "producer", "role": role}
    associate = reconcile if mode == "producer" else reconstruct
    edges, groups, dispositions = associate(subject, typed, machine, facts | machine_result.facts,
                                            base=int(image["imageBase"], 16), covered=covered)
    comparisons_status, differences = comparisons(inputs, cell)
    failed = {"dwarf-census": typed["status"] != "complete", "machine-census": machine["status"] != "complete",
              "association": any(e["status"] == "conflict" for e in edges)
              or typed["status"] != "complete" or machine["status"] != "complete"}
    checks = []
    for key in sorted(CHECKS):
        status = comparisons_status.get(key, "fail" if failed.get(key) else "pass")
        reason = ("capture-mismatch" if key.startswith("capture-") else
                  key + "-mismatch" if key in ("twin", "rebuild") else "inspection-failed")
        if key == "graph" and graph.missing_link_inputs:
            status, reason = "unavailable", "missing-input"
        checks.append({"kind": key, "status": status, "evidence": evidence["checks"][key],
                       "reasons": [reason] if status != "pass" else []})
    attestation_states = {
        "signed-inputs": ("verified", []), "local-provenance": ("recorded", []),
        "compiler-lineage": ("shared", []), "decoder-lineage": ("recorded", []),
        "independent-authentication": ("unavailable", ["missing-authentication"]),
        "witnessed-custody": ("unavailable", ["missing-custody"]),
        "access-order": ("unavailable", ["missing-paired-model"]),
        "independent-replay": ("unavailable", ["dependency-unavailable"]),
        "non-author-review": ("unavailable", ["missing-review"]),
    }
    graph.verify()
    manifest = {
        **header, "twinStatus": comparisons_status["twin"], "captureStatus": comparisons_status["capture-raw"],
        "rebuildStatus": comparisons_status["rebuild"], "identities": [graph.identities[k] for k in sorted(graph.identities)],
        "steps": graph.steps, "artifacts": [graph.artifacts[k] for k in sorted(graph.artifacts)],
        "associations": edges, "groups": groups, "dispositions": dispositions, "checks": checks,
        "attestations": [{"kind": key, "status": attestation_states[key][0], "reasons": attestation_states[key][1],
                          "evidence": evidence["attestations"][key]} for key in sorted(ATTESTATIONS)],
    }
    return {"manifest.json": manifest, "image.json": image, "dwarf.json": typed, "machine.json": machine,
            "capture-comparisons.json": differences,
            "provenance-gaps.json": {"missingLinkInputs": sorted(graph.missing_link_inputs)},
            "projected-access.json": {name: sorted({tuple(pair) for pair in elf.view.access})
                                      for name, elf in projected.items()}}


def _freeze(path, records):
    with path.open("xb") as stream:
        stream.write(canonical(records))
    path.chmod(0o400)


def _write(directory, values):
    directory.mkdir(mode=0o700, parents=True)
    for path, value in values.items():
        _freeze(directory / path, value)


def _normalize(document):
    if document["provider"] == "call-pair-same-link-census-v1":
        return document | {"readerSha256": document["role"], "producerSha256": "producer"}
    if document["provider"] == "call-pair-same-link-source-v1":
        result = dict(document)
        for role in ("dwarf", "machine"):
            result[role] = result[role] | {"id": role}
        result["identities"] = [row for row in result["identities"] if row["id"] not in KINDS]
        result["artifacts"] = [row for row in result["artifacts"] if
                               row["role"] not in ("producer-file", "reader-file", "machine-census", "dwarf-census")]
        result["checks"] = [row | {"evidence": [key for key in row["evidence"]
                            if not key.startswith(("a/producer/", "a/reader/"))]} for row in result["checks"]]
        result["attestations"] = [row | {"evidence": []} if row["kind"] == "decoder-lineage" else row
                                  for row in result["attestations"]]
        return result
    return document



def _attempt_failures(root):
    inventory = root / "input/original/inventory.json"
    retained = None
    if inventory.is_file() and not inventory.is_symlink() and inventory.resolve() == inventory:
        raw = read_regular(inventory)
        if digest(raw) == INVENTORIES["original"][1]:
            retained = parse(raw)
    result = {}
    for cell in CELLS:
        relative = f"{cell}/measured/capture.json"
        capture = root / "input/original/acceptance" / relative
        expected = retained.get(relative, [None, None])[1] if retained is not None else None
        try:
            observed = digest(read_regular(capture)) if capture.resolve() == capture else None
        except (OSError, ValueError):
            observed = None
        reason = "missing-input" if None in (expected, observed) else "artifact-mismatch"
        if expected is not None and observed == expected:
            continue
        result[cell] = {
            "schemaVersion": 1, "provider": "call-pair-same-link-failure-v1", "baseCommit": BASE,
            "cell": cell, "capturePath": relative, "expectedCaptureSha256": expected,
            "observedCaptureSha256": observed, "reasons": [reason],
            "evidence": [] if retained is None else [aid("external/inventory.json")],
        }
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("seal", "run", "verify", "compare"))
    parser.add_argument("--inputs", type=private_path)
    parser.add_argument("--map", type=private_path)
    parser.add_argument("--map-sha256")
    parser.add_argument("--mode", choices=tuple(TOOLS))
    parser.add_argument("--out", type=private_path)
    parser.add_argument("--other", type=private_path)
    args = parser.parse_args(argv)
    if args.action == "compare":
        report = {}
        for cell in CELLS:
            for name in ("manifest.json", "image.json", "dwarf.json", "machine.json", "capture-comparisons.json",
                         "provenance-gaps.json", "projected-access.json"):
                left, right = [parse(read_regular(path / cell / name)) for path in (args.out, args.other)]
                if name in ("capture-comparisons.json", "provenance-gaps.json", "projected-access.json"):
                    equal = left == right
                else:
                    equal = canonical(_normalize(left)) == canonical(_normalize(right))
                if not equal:
                    report[f"{cell}/{name}"] = {"producer": digest(canonical(left)),
                                                 "reconstruction": digest(canonical(right))}
        print(canonical(report).decode(), end="")
        return 1 if report else 0
    require(args.inputs and args.map and args.mode, "missing frozen input, map or implementation")
    scratch = private_path(Path("build/tmp"))
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        context = _context(args.inputs, scratch)
    except (OSError, ValueError):
        if args.action == "run" and args.out is not None and not args.out.exists():
            failures = _attempt_failures(args.inputs)
            if failures:
                _write(args.out, {cell + ".failure.json": data for cell, data in failures.items()})
        raise
    frozen, graphs, binary, engine = _frozen_mode(args.mode, context)
    if args.action == "seal":
        _freeze(args.map, frozen)
        print(digest(canonical(frozen)))
        return 0
    stored = read_regular(args.map)
    require(digest(stored) == args.map_sha256 and stored == canonical(frozen), "map identity differs")
    verify = args.action == "verify"
    require(args.out is not None and args.out.exists() == verify,
            "verification requires a retained output, production requires a fresh output directory")
    failures = {}
    for cell in CELLS:
        try:
            values, evidence = graphs[cell]
            documents = _run_cell(context, values, evidence, cell, args.mode, binary, engine, scratch)
            if verify:
                directory = args.out / cell
                require({path.name for path in directory.iterdir()} == documents.keys(),
                        "retained output file set differs")
                changed = [name for name, document in documents.items()
                           if read_regular(directory / name) != canonical(document)]
                if changed:
                    failures[cell] = ["replay-mismatch " + name for name in sorted(changed)]
            else:
                _write(args.out / cell, documents)
            for role in ("dwarf", "machine"):
                if documents[f"{role}.json"]["status"] != "complete":
                    failures.setdefault(cell, []).append(role + ": inspection-failed")
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            failures[cell] = [str(exc)]
    if verify:
        require({path.name for path in args.out.iterdir()} == set(CELLS) | {"failures.json"},
                "retained cell set differs")
        require(parse(read_regular(args.out / "failures.json")) == {}, "retained replay reported abstentions")
    elif args.out.exists():
        _freeze(args.out / "failures.json", failures)
    else:
        _write(args.out, {"failures.json": failures})
    print(canonical(failures).decode(), end="")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
