"""Offline, frozen-attachment same-link development inspection."""

import argparse
from functools import partial
import importlib.metadata
import os
from pathlib import Path
import shutil
import subprocess
import sys

from .canonical import aid, canonical, digest, identity, installed_path, off, parse, require, source_id
from . import dwarf, machine as primary_machine, recon_dwarf, recon_machine
from .decoder import gnu_prefix
from .dwarf import RegisteredUnits
from .elf import Elf, ProjectedBytes, relocation_key
from .graph import ATTESTATIONS, CHECKS, history_graph
from .history import CONTROL, OBSERVED, PACKAGES, PROFILE, comparisons, policies, verify_history
from .inputs import BASE, CELLS, INVENTORIES, POLICY, HistoricalInputs, private_path, read_regular
from .machine import bounds_metadata
from .project_text import project as project_assembly
from .reconcile import census
from .recon_decode import nasm_prefix
from .reconstruction import reconstruct
from .recon_elf import ReconstructionElf

HERE = Path(__file__).resolve().parent
CHECKOUT = HERE.parents[2]
MODULE = HERE.relative_to(CHECKOUT)
TOOLS = {"producer": "objdump", "reconstruction": "ndisasm"}
KINDS = {"producer": "producer", "elf": "elf-reader", "dwarf": "dwarf-reader",
         "machine": "machine-decoder"}

SHARED_SOURCES = (
    "__main__.py", "canonical.py", "decoder.py", "dwarf.py", "elf.py", "graph.py",
    "history.py", "inputs.py", "machine.py", "project_text.py", "reconcile.py", "supplement.py",
)
MODE_SOURCES = {"producer": (),
                "reconstruction": ("recon_decode.py", "recon_dwarf.py", "recon_elf.py", "recon_machine.py",
                                   "reconstruction.py")}


def reader_sources(mode):
    sources = {
        "elf": {"elf.py", "canonical.py", "reconcile.py"},
        "dwarf": {"dwarf.py", "elf.py", "canonical.py", "reconcile.py"},
        "machine": {"machine.py", "elf.py", "decoder.py", "canonical.py", "reconcile.py", "project_text.py"},
    }
    if mode == "reconstruction":
        sources["elf"].add("recon_elf.py")
        sources["dwarf"].update(("recon_dwarf.py", "recon_elf.py"))
        sources["machine"].update(("recon_elf.py", "recon_machine.py", "recon_decode.py"))
    return sources


def _command(argv):
    return subprocess.run(argv, check=True, capture_output=True, timeout=20,
                          env={**os.environ, "LC_ALL": "C"}).stdout


def _native_files(executable):
    stdout = _command(["ldd", str(executable)]).decode("utf-8")
    return {Path(word).resolve() for line in stdout.splitlines() for word in line.split()
            if word.startswith("/")} | {Path(executable).resolve()}


def _named_files(paths, prefix, source_root=None):
    named = {}
    for path in paths:
        key = (path.relative_to(source_root).as_posix() if source_root is not None
               else installed_path("/" + path.name).removeprefix("installed/"))
        require(key not in named or path == named[key], "dependency path collision")
        named[key] = path
    return {f"{prefix}/{key}": path.read_bytes() for key, path in sorted(named.items())}


def local_role_files(mode, historical=()):
    role_sources = {role: {HERE / file for file in filenames} for role, filenames in reader_sources(mode).items()}
    role_sources["producer"] = {HERE / file for file in (*SHARED_SOURCES, *MODE_SOURCES[mode])} | set(historical)
    return {
        role: _named_files(files, "producer" if role == "producer" else f"reader/{role}", CHECKOUT)
        for role, files in role_sources.items()
    }


def environment(mode):
    binary = shutil.which(TOOLS[mode])
    require(binary is not None and not Path(binary).resolve().is_relative_to(CHECKOUT),
            "missing trusted host decoder")
    engine = "gnu" if mode == "producer" else "nasm"
    revision = _command(["git", "rev-parse", "HEAD"]).decode().strip()
    require(not _command(["git", "status", "--porcelain", "--", str(MODULE)]).strip(),
            "inspection implementation must be committed")
    sources = {HERE / file for file in (*SHARED_SOURCES, *MODE_SOURCES[mode])}
    historical = {
        Path(module.__file__).resolve() for name, module in sys.modules.copy().items()
        if name.startswith(("oracle.call_pairs.capture_comparison", "oracle.call_pairs.compiler_controls",
                            "oracle.call_pairs.toolchain")) and getattr(module, "__file__", None)
    }
    for file in sorted(sources | historical):
        require(file.read_bytes() == _command(["git", "show", f"{revision}:{file.relative_to(CHECKOUT)}"]),
                "active implementation or historical helper differs from checkpoint")
    banner = subprocess.run([binary, "--version" if engine == "gnu" else "-v"], check=True,
                            capture_output=True, timeout=15)
    version = (banner.stdout or banner.stderr).decode().splitlines()[0]
    pyversion = sys.version.replace("\n", " ")
    runtime = _native_files(sys.executable)
    deps = importlib.metadata.distribution("pyelftools")
    dependency_root = Path(deps.locate_file("")).resolve()
    python_files = {Path(module.__file__).resolve() for name, module in sys.modules.copy().items()
                    if (name == "elftools" or name.startswith("elftools.")) and getattr(module, "__file__", None)}
    native = {"machine": _native_files(binary)}
    for tool in ("bsdtar", "git", "gpgv"):
        path = shutil.which(tool)
        require(path is not None, f"missing offline dependency: {tool}")
        native.setdefault("producer", set()).update(_native_files(path))
    roles = {}
    for role, files in local_role_files(mode, historical).items():
        prefix = "producer" if role == "producer" else f"reader/{role}"
        files.update(_named_files(runtime | native.get(role, set()), f"{prefix}/runtime"))
        detail = version if role == "machine" else f"{revision} CPython {pyversion}"
        if role in ("producer", "dwarf") or mode == "reconstruction":
            detail += f" pyelftools {deps.version}"
            files.update(_named_files(python_files, f"{prefix}/python", dependency_root))
        roles[role] = {"kind": KINDS[role], "name": mode + "/" + role, "version": detail, "files": files}
    return revision, binary, engine, roles


def _evidence_map(graph, work, base, external, signed, diagnostics):
    measured = [work[key] for key in ("rich", "stripped", "caller.o", "callees.o", "link.map")]
    machine = [*measured, *(work[key] for key in ("caller.s", "callees.s", "caller.lst", "callees.lst")),
               external["ranges"], base[CONTROL]]
    typed = [work["rich"], external["scope"], aid("source/image.json"), base[CONTROL]]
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
    inputs, base, lock, profile, _, effective, observed, link_faults = context
    revision, binary, engine, roles = environment(mode)
    graphs = {}
    for cell in CELLS:
        values = history_graph(inputs, cell, base, lock, profile, effective[cell, "measured"], observed, roles,
                               link_faults)
        graph, _, work, base_ids, external, signed, diagnostics = values
        evidence = _evidence_map(graph, work, base_ids, external, signed, diagnostics)
        graphs[cell] = (values, evidence)
    frozen = {
        "revision": revision, "mode": mode, "elfRanges": inputs.ranges,
        "cells": {cell: {"identities": values[0].identities, "artifactExpectations": values[0].artifacts,
                         "evidence": evidence, "missingLinkInputs": sorted(values[0].missing_link_inputs),
                         "disputedLinkInputs": values[0].disputed_link_inputs,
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


def _conflict_present(edges, groups):
    if any(row["status"] == "conflict" for row in edges):
        return True
    incident = {record for row in edges for record in (row["dwarf"], row["machine"])}
    return any("coordinate-conflict" in group["reasons"] and
               any(record not in incident for _, record in group["members"]) for group in groups)


def _run_cell(context, values, evidence, cell, mode, binary, engine, scratch):
    from .reconcile import reconcile
    if mode == "reconstruction":
        machine_reader = recon_machine
        decoder = partial(nasm_prefix, binary, scratch=scratch)
    else:
        machine_reader = primary_machine
        decoder = partial(gnu_prefix, binary, scratch=scratch)
    inputs, _, _, _, control, _, _, _ = context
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
    places = machine_reader.contributions(full, map_bytes)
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
    companion, = {target["unit"].encode() for target in control["targets"]}
    registration = RegisteredUnits(control["caller"]["unit"].encode(), companion, b"/work")
    if mode == "producer":
        rows, facts, coverage, gaps, errors, units = dwarf.inspect(full["rich"], named, dwarf_inputs, registration)
    else:
        rows, facts, coverage, gaps, errors, units = recon_dwarf.inspect(
            full["rich"], images_raw["rich"], named, dwarf_inputs, registration)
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
    listings, text_access = {}, {}
    for name in ("caller.o", "callees.o"):
        listing, assembly, access = project_assembly(projected[name], *(
            inputs.tree("original", "acceptance/" + prefix + name.removesuffix(".o") + suffix)
            for suffix in (".lst", ".s")
        ))
        listings[name] = machine_reader.listing_rows(projected[name], listing, assembly)
        text_access[name] = access
    machine_places = machine_reader.contributions(projected, map_bytes)
    machine_result = machine_reader.inspect(projected, machine_places, listings,
                                            lambda _file, _section, start, data: decoder(start, data),
                                            named, machine_inputs)
    machine = census(subject, "machine", identity(graph.identities["machine"], graph.artifacts), producer,
                     POLICY, machine_inputs, machine_result.rows, machine_result.coverage, machine_result.gaps,
                     machine_result.errors)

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
                                            base=int(image["imageBase"], 16),
                                            covered=partial(machine_reader.covered, machine_result.boundaries))
    comparisons_status, differences = comparisons(inputs, cell)
    failed = {"dwarf-census": typed["status"] != "complete", "machine-census": machine["status"] != "complete",
              "association": _conflict_present(edges, groups)
              or typed["status"] != "complete" or machine["status"] != "complete"}
    checks = []
    for key in sorted(CHECKS):
        if key == "graph":
            checks.append(graph.link_check(evidence["checks"][key]))
            continue
        status = comparisons_status.get(key, "fail" if failed.get(key) else "pass")
        reason = ("capture-mismatch" if key.startswith("capture-") else
                  key + "-mismatch" if key in ("twin", "rebuild") else "inspection-failed")
        checks.append({"kind": key, "status": status, "evidence": evidence["checks"][key],
                       "reasons": [reason] if status != "pass" else []})
    attestation_states = {
        "signed-inputs": ("verified", []), "local-provenance": ("recorded", []),
        "compiler-lineage": ("shared", []), "decoder-lineage": ("shared", []),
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
            "provenance-gaps.json": {"missingLinkInputs": sorted(graph.missing_link_inputs),
                                     **({"disputedLinkInputs": graph.disputed_link_inputs}
                                        if graph.disputed_link_inputs else {})},
            "projected-access.json": {
                "elf": {name: sorted({tuple(pair) for pair in elf.view.access}) for name, elf in projected.items()},
                "assembly": text_access,
            }}


def _freeze(path, records):
    with path.open("xb") as stream:
        stream.write(canonical(records))
    path.chmod(0o400)


def _write(directory, values):
    directory.mkdir(mode=0o700, parents=True)
    for path, value in values.items():
        _freeze(directory / path, value)


PROVENANCE_ROLES = {"reader-file", "producer-file"}
CENSUS_ROLES = {"machine-census", "dwarf-census"}


def _comparison_manifests(left, right, left_map, right_map):
    """Retain both implementation graphs and reconcile the shared graph."""
    documents, maps = (left, right), (left_map, right_map)
    artifacts = [{row["id"]: row for row in doc["artifacts"]} for doc in documents]
    specific = [{key: row for key, row in rows.items() if row["role"] in PROVENANCE_ROLES} for rows in artifacts]
    for doc, rows, pin in zip(documents, artifacts, maps, strict=True):
        require(all(rows.get(key) == value for key, value in pin["artifactExpectations"].items()),
                "shared or implementation artifact differs from the frozen map")
        require({row["id"]: row for row in doc["identities"]} == pin["identities"],
                "identity or dependency list differs from the frozen map")
    require(all(specific[0][key] == specific[1][key] for key in specific[0].keys() & specific[1].keys()),
            "shared implementation evidence differs")
    implementation = {
        mode: {
            "artifacts": list(specific[index].values()),
            "identities": [row for row in doc["identities"] if row["id"] in KINDS],
            "censuses": {role: {"source": doc[role]["id"], "artifact": artifacts[index][doc[role]["artifact"]]}
                         for role in ("dwarf", "machine")},
        } for index, (mode, doc) in enumerate(zip(TOOLS, documents, strict=True))
    }

    def evidence_rows(kind, index):
        row_maps = [{row["kind"]: row for row in doc[kind]} for doc in documents]
        peers = [pin["evidence"][kind] for pin in maps]
        result = []
        for name, row in row_maps[index].items():
            require(all(row_map[name]["evidence"] == expected[name]
                        for row_map, expected in zip(row_maps, peers, strict=True)), "frozen evidence differs")
            shared = [maps[index]["comparisonKeys"].get(key, key)
                      for key in row["evidence"] if key not in specific[index]]
            readers = {
                mode: [maps[i]["comparisonKeys"][key] for key in table[name]["evidence"] if key in specific[i]]
                for i, (mode, table) in enumerate(zip(TOOLS, row_maps, strict=True))
            }
            result.append(row | {"evidence": {"shared": shared, "implementation": readers}})
        return result

    views = []
    for index, doc in enumerate(documents):
        shared_artifacts = []
        for key, row in artifacts[index].items():
            if key in specific[index]:
                continue
            if row["role"] in CENSUS_ROLES:
                role = row["role"].removesuffix("-census")
                row = row | {
                    "bytes": {mode: bound["censuses"][role]["artifact"]["bytes"]
                              for mode, bound in implementation.items()},
                    "sha256": {mode: bound["censuses"][role]["artifact"]["sha256"]
                               for mode, bound in implementation.items()},
                }
            shared_artifacts.append(row)
        views.append(doc | {
            "dwarf": doc["dwarf"] | {"id": "dwarf"},
            "machine": doc["machine"] | {"id": "machine"},
            "implementation": implementation,
            "artifacts": shared_artifacts,
            "identities": [row for row in doc["identities"] if row["id"] not in KINDS],
            "checks": evidence_rows("checks", index), "attestations": evidence_rows("attestations", index),
            "associations": [edge | {"evidence": [maps[index]["comparisonKeys"].get(key, key)
                                                    for key in edge["evidence"]]}
                             for edge in doc["associations"]],
        })
    return views


def _comparison_documents(name, documents, left_map, right_map):
    if name == "manifest.json":
        return _comparison_manifests(*documents, left_map, right_map)
    if name in ("dwarf.json", "machine.json"):
        return [
            doc | {"readerSha256": doc["role"], "producerSha256": "producer",
                   "errors": [error | {"evidence": [pin["comparisonKeys"].get(key, key)
                                                     for key in error["evidence"]]}
                              for error in doc["errors"]]}
            for doc, pin in zip(documents, (left_map, right_map), strict=True)
        ]
    if name == "projected-access.json":
        both = {mode: doc["elf"] for mode, doc in zip(TOOLS, documents, strict=True)}
        return [doc | {"elf": both} for doc in documents]
    return documents


def _load_frozen(path, sha256, mode, context):
    stored = read_regular(path)
    require(digest(stored) == sha256, "external map digest differs")
    frozen, graphs, binary, engine = _frozen_mode(mode, context)
    require(stored == canonical(frozen), "map mode, inputs or identity differs")
    return parse(stored), graphs, binary, engine


def _replay(directory, context, graphs, mode, binary, engine, scratch, *, verify):
    require(directory.exists() == verify,
            "verification requires a retained output, production requires a fresh output directory")
    failures = {}
    for cell in CELLS:
        try:
            values, evidence = graphs[cell]
            documents = _run_cell(context, values, evidence, cell, mode, binary, engine, scratch)
            if verify:
                cell_dir = directory / cell
                require(cell_dir.resolve() == cell_dir and {path.name for path in cell_dir.iterdir()} == documents.keys(),
                        "retained output file set differs")
                changed = [name for name, document in documents.items()
                           if read_regular(cell_dir / name) != canonical(document)]
                if changed:
                    failures[cell] = ["replay-mismatch " + name for name in sorted(changed)]
            else:
                _write(directory / cell, documents)
            for role in ("dwarf", "machine"):
                if documents[f"{role}.json"]["status"] != "complete":
                    failures.setdefault(cell, []).append(role + ": inspection-failed")
            manifest = documents["manifest.json"]
            if _conflict_present(manifest["associations"], manifest["groups"]):
                failures.setdefault(cell, []).append("coordinate-conflict")
            if any(check["kind"] == "graph" and check["status"] != "pass" for check in manifest["checks"]):
                failures.setdefault(cell, []).append("graph: dependency-unavailable")
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            failures[cell] = [str(exc)]
    if verify:
        require({path.name for path in directory.iterdir()} == set(CELLS) | {"failures.json"},
                "retained cell set differs")
        require(parse(read_regular(directory / "failures.json")) == {}, "retained replay reported abstentions")
    else:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _freeze(directory / "failures.json", failures)
    return failures


def _compare(args, context, scratch):
    require(args.out and args.other and args.map and args.other_map and args.out != args.other,
            "comparison requires two outputs and two separately frozen maps")
    modes = {}
    failures = {}
    for mode, path, sha, directory in (
        ("producer", args.map, args.map_sha256, args.out),
        ("reconstruction", args.other_map, args.other_map_sha256, args.other),
    ):
        frozen, graphs, binary, engine = _load_frozen(path, sha, mode, context)
        modes[mode] = frozen
        failures[mode] = _replay(directory, context, graphs, mode, binary, engine, scratch, verify=True)
    if any(failures.values()):
        return {"verificationFailures": failures}
    report = {}
    for cell in CELLS:
        for name in ("manifest.json", "image.json", "dwarf.json", "machine.json", "capture-comparisons.json",
                     "provenance-gaps.json", "projected-access.json"):
            documents = [parse(read_regular(path / cell / name)) for path in (args.out, args.other)]
            left, right = _comparison_documents(name, documents,
                                                *(frozen["cells"][cell] for frozen in modes.values()))
            if canonical(left) != canonical(right):
                report[f"{cell}/{name}"] = {mode: digest(canonical(doc))
                                            for mode, doc in zip(modes, documents, strict=True)}
    return report


def _attempt_failures(root):
    inventory = root / "input/original/inventory.json"
    retained = None
    disputed = False
    if inventory.is_file() and not inventory.is_symlink() and inventory.resolve() == inventory:
        raw = read_regular(inventory)
        disputed = digest(raw) != INVENTORIES["original"][1]
        if not disputed:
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
        reasons = []
        if disputed or (expected is not None and observed is not None and observed != expected):
            reasons.append("artifact-mismatch")
        if observed is None or (expected is None and not disputed):
            reasons.append("missing-input")
        if not reasons:
            continue
        result[cell] = {
            "schemaVersion": 1, "provider": "call-pair-same-link-failure-v1", "baseCommit": BASE,
            "cell": cell, "capturePath": relative, "expectedCaptureSha256": expected,
            "observedCaptureSha256": observed, "reasons": reasons,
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
    parser.add_argument("--other-map", type=private_path)
    parser.add_argument("--other-map-sha256")
    args = parser.parse_args(argv)
    require(args.inputs and args.map and (args.mode or args.action == "compare"),
            "missing frozen input, map or implementation")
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
    if args.action == "seal":
        frozen, *_ = _frozen_mode(args.mode, context)
        _freeze(args.map, frozen)
        print(digest(canonical(frozen)))
        return 0
    if args.action == "compare":
        failures = _compare(args, context, scratch)
    else:
        require(args.out is not None, "missing replay output")
        _, graphs, binary, engine = _load_frozen(args.map, args.map_sha256, args.mode, context)
        failures = _replay(args.out, context, graphs, args.mode, binary, engine, scratch,
                           verify=args.action == "verify")
    print(canonical(failures).decode(), end="")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
