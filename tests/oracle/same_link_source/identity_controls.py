"""Independently audit the local Python file closure of each inspection role."""

import ast
from collections import defaultdict
from contextlib import chdir
from importlib.util import resolve_name
from pathlib import Path
import sys

from oracle.call_pairs.same_link_source import decoder, dwarf, elf, graph, machine, project_text
from oracle.call_pairs.same_link_source import recon_decode, recon_dwarf, recon_elf, recon_machine, reconcile
from oracle.call_pairs.same_link_source.__main__ import _image_document, local_role_files
from oracle.call_pairs.same_link_source.canonical import identity
from oracle.call_pairs.same_link_source.reconstruction import reconstruct
from tests.oracle.same_link_source import fixture_decode, fixture_source, function_evidence, harness, scenarios

SOURCE = Path("oracle/call_pairs/same_link_source")
AUTHORED = Path("tests/oracle/same_link_source")
REPOSITORY = Path(__file__).resolve().parents[3]


def _repository_root():
    root = REPOSITORY
    if not (root / SOURCE).is_dir() or not (root / AUTHORED).is_dir():
        raise RuntimeError(f"cannot locate repository root from {__file__}")
    return root


def _module_path(name):
    return Path(*name.split(".")).with_suffix(".py")


def _entry(function):
    return function.__module__


def _closure(roots, *, role, fixture, reconstruction):
    found = set()
    root = _repository_root()
    while roots:
        module = roots.pop()
        path = _module_path(module)
        if path in found or not (path.is_relative_to(SOURCE) or path.is_relative_to(AUTHORED)):
            continue
        absolute = root / path
        if not absolute.is_file():
            # ImportFrom also queues names that denote attributes, not modules.
            continue
        reconstruction_only = path.name.startswith("recon_") or path.name == "reconstruction.py"
        if (not reconstruction and reconstruction_only) or fixture and path == SOURCE / "recon_decode.py":
            continue
        found.add(path)
        # Only the image encoder is used from the measured CLI module in fixture runs.
        if fixture and path == SOURCE / "__main__.py":
            continue
        # Graph's fixture operations do not dispatch historical measurements.
        if fixture and path in {SOURCE / "history.py", SOURCE / "supplement.py"}:
            found.remove(path)
            continue
        package = module.rpartition(".")[0]
        tree = ast.parse(absolute.read_bytes())
        if role == "elf" and path == AUTHORED / "function_evidence.py":
            # ELF executes _verify_symbols. The DWARF role owns verify_functions.
            tree.body = [node for node in tree.body if not (
                isinstance(node, ast.FunctionDef) and node.name == "verify_functions")]
        for item in ast.walk(tree):
            if isinstance(item, ast.Import):
                roots.update(alias.name for alias in item.names)
            elif isinstance(item, ast.ImportFrom):
                target = ("." * item.level) + (item.module or "")
                imported = resolve_name(target, package) if item.level else target
                roots.add(imported)
                roots.update(f"{imported}.{alias.name}" for alias in item.names)
    return found


def active_roles(mode, *, fixture):
    reconstruction = mode == "reconstruction"
    elf_entry = recon_elf.ReconstructionElf if reconstruction else elf.Elf
    dwarf_entry = recon_dwarf.inspect if reconstruction else dwarf.inspect
    machine_entry = recon_machine.inspect if reconstruction else machine.inspect
    if fixture:
        decode_entry = fixture_decode.reconstruction if reconstruction else fixture_decode.producer
    else:
        decode_entry = recon_decode.nasm_prefix if reconstruction else decoder.gnu_prefix
    roots = {
        "elf": {_entry(elf_entry), _entry(elf.ProjectedBytes.from_bytes)},
        "dwarf": {_entry(elf_entry), _entry(dwarf_entry)},
        "machine": {_entry(elf_entry), _entry(machine_entry), _entry(decode_entry)},
    }
    if fixture:
        roots["elf"].add(_entry(function_evidence._verify_symbols))
        roots["dwarf"].add(_entry(function_evidence.verify_functions))
        dispatch = (fixture_source.resources, harness.run, _image_document, fixture_source.source_document)
    else:
        roots["machine"].add(_entry(project_text.project))
        dispatch = (_image_document, graph.history_graph)
    roots["producer"] = set.union(*roots.values(), {_entry(fn) for fn in (
        *dispatch, reconcile.census, reconstruct if reconstruction else reconcile.reconcile,
    )})
    result = {role: _closure(names, role=role, fixture=fixture, reconstruction=reconstruction)
              for role, names in roots.items()}
    if fixture:
        # The scenario table supplies input on import without running a fixture function.
        result["producer"].add(_module_path(scenarios.__name__))
    return result


def profiled(action):
    active = set()
    root = _repository_root()
    checkout = str(root) + "/"
    prefixes = (str(SOURCE) + "/", str(AUTHORED) + "/")

    def call(frame, event, _arg):
        if event == "call":
            name = frame.f_code.co_filename.removeprefix(checkout)
            if name.startswith(prefixes):
                active.add(name)

    # The fixture harness reads the repository-relative paths in its catalog.
    with chdir(root):
        previous = sys.getprofile()
        try:
            sys.setprofile(call)
            action()
        finally:
            sys.setprofile(previous)
    if not active:
        raise AssertionError("empty local execution profile")
    return {Path(name) for name in active}


def role_bindings(mode, *, fixture):
    if fixture:
        with chdir(_repository_root()):
            catalog = harness.role_graph(mode)
    else:
        catalog = graph.Graph()
        for role, files in local_role_files(mode).items():
            paths = [catalog.add(path, bytes_, "reader-file") for path, bytes_ in files.items()]
            catalog.identity(role, harness.KINDS[role], role, "authored-control", paths)
    return catalog


def require_role_coverage(active, declared):
    for role, paths in active.items():
        if not paths:
            raise AssertionError(f"empty active closure for {role}")
        missing = paths - {path for path, roles in declared.items() if role in roles}
        if missing:
            raise AssertionError(f"unbound active {role} imports: {sorted(map(str, missing))}")


def file_roles(catalog):
    roles = defaultdict(set)
    for role, value in catalog.identities.items():
        for key in value["files"]:
            path = Path(catalog.artifacts[key]["path"])
            local = Path(*path.parts[1 if role == "producer" else 2:])
            if local.is_relative_to(SOURCE) or local.is_relative_to(AUTHORED):
                roles[local].add(role)
    return roles


def identities(catalog):
    return {role: identity(value, catalog.artifacts) for role, value in catalog.identities.items()}
