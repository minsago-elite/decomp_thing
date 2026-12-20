#!/usr/bin/env python3
"""Check the pinned GCC development inventory and local object availability."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zlib


ROOT = Path(__file__).resolve().parents[3]
INVENTORY = Path(__file__).with_name("inventory.json")
STUDY = {
    "commit": "b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d",
    "tree": "658f7153e6010890f9c390fa354a04459051c116",
}
# Anchor the commitments even when an event checkout lacks the study commit.
INVENTORY_SHA256 = "3159a7bf1bb0cd5da2ea3c902152d94b2f576c77b661522df3fd18a75a29a30d"
PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")
OID = re.compile(r"[0-9a-f]{40}")
MAX_PAYLOAD = 64 * 1024 * 1024
ORIGINS = {
    "upstream-release-metadata", "project-build-record", "gcc-driver-build",
    "project-oracle", "historical-score-capture", "selected-export-profile",
    "selected-function-capture", "machine-call-capture", "external-call-capture",
}
DOCUMENT_ROLES = {
    "machine-call-evidence", "external-call-evidence",
    "historical-score-binding", "historical-score-qualification",
    "selected-full-export-binding", "selected-qualification",
}


class InventoryError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InventoryError(message)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def load_inventory():
    with INVENTORY.open("rb") as source:
        data = source.read(65537)
    require(len(data) <= 65536, "inventory exceeds byte limit")
    return json.loads(data, object_pairs_hook=unique_fields)


def safe_path(value):
    require(isinstance(value, str) and len(value) <= 240 and all(
        PATH_PART.fullmatch(part) and part.lower() not in {".", "..", ".git"}
        for part in value.split("/")
    ), "unsafe inventory path")
    return value


def validate_inventory(inventory):
    require(type(inventory) is dict and set(inventory) == {
        "schemaVersion", "studySnapshot", "redistribution", "files"
    }, "unsupported inventory fields")
    require(inventory["redistribution"] == "unresolved", "unsupported redistribution claim")
    require(type(inventory["schemaVersion"]) is int and inventory["schemaVersion"] == 1
            and inventory["studySnapshot"] == STUDY, "incorrect schema version or study snapshot")
    rows = inventory["files"]
    require(type(rows) is list and 0 < len(rows) <= 64, "invalid file inventory")

    paths, roles = set(), set()
    for row in rows:
        fields = {"path", "role", "origin", "bytes", "sha256"}
        require(type(row) is dict and set(row) in (fields, fields | {"decoded"}),
                "unsupported file inventory fields or rights claim")
        path = safe_path(row["path"])
        role, origin = row["role"], row["origin"]
        require(isinstance(role, str) and isinstance(origin, str) and origin in ORIGINS,
                "invalid evidence role or origin")
        require(path not in paths and role not in roles, "duplicate inventory path or role")
        paths.add(path)
        roles.add(role)
        require(path.endswith(".gz") == ("decoded" in row), "missing or unexpected decoded commitment")
        for record in (row, row.get("decoded", row)):
            require(type(record) is dict and {"bytes", "sha256"} <= set(record)
                    and type(record["bytes"]) is int and 0 < record["bytes"] <= MAX_PAYLOAD
                    and isinstance(record["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]),
                    "invalid byte commitment")

    canonical = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    require(hashlib.sha256(canonical).hexdigest() == INVENTORY_SHA256,
            "file inventory differs from the pinned v1 commitments")


def check_bytes(data, commitment, label):
    require(len(data) == commitment["bytes"], f"byte count differs: {label}")
    require(hashlib.sha256(data).hexdigest() == commitment["sha256"], f"SHA-256 differs: {label}")


def read_file(root, row):
    relative = row["path"]
    path = root / relative
    try:
        require(path.resolve(strict=True) == path and path.is_file(),
                f"expected a regular file without symlinks: {relative}")
        with path.open("rb") as source:
            data = source.read(row["bytes"] + 1)
    except (OSError, RuntimeError):
        raise InventoryError(f"cannot read retained file: {relative}") from None
    check_bytes(data, row, relative)
    return data


def decode_gzip(data, commitment, path):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        decoded = decoder.decompress(data, commitment["bytes"] + 1)
    except zlib.error:
        raise InventoryError(f"invalid gzip: {path}") from None
    require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
            f"gzip is incomplete, oversized or has trailing bytes: {path}")
    check_bytes(decoded, commitment, f"{path} (decoded)")
    return decoded


def verify_files(root, inventory):
    validate_inventory(inventory)
    documents, by_role, snapshot_blobs = {}, {}, {}
    missing_optional = []
    for row in inventory["files"]:
        if row["origin"] == "external-call-capture" and not os.path.lexists(root / row["path"]):
            missing_optional.append(row["path"])
            continue
        data = read_file(root, row)
        header = f"blob {len(data)}\0".encode()
        digest = hashlib.sha1(header, usedforsecurity=False)
        digest.update(data)
        snapshot_blobs[row["path"]] = digest.hexdigest()
        role = row["role"]
        by_role[role] = row
        if "decoded" in row:
            data = decode_gzip(data, row["decoded"], row["path"])
        if role in DOCUMENT_ROLES:
            documents[role] = json.loads(data)

    for prefix, role, binding_role in (
        ("historical-score", "historical-score-model", "historical-score-binding"),
        ("selected", "selected-model", "selected-full-export-binding"),
    ):
        binding = documents[binding_role]["programModel"]
        qualification = documents[f"{prefix}-qualification"]
        model = by_role[role].get("decoded", by_role[role])
        require(binding["sha256"] == model["sha256"] == qualification["programModelSha256"]
                and binding["bytes"] == model["bytes"] == qualification["programModelBytes"],
                f"{prefix} model, binding and qualification disagree")
    if "external-call-evidence" in documents:
        reference = documents["external-call-evidence"]["sourceEvidence"]
        require(all(reference[key] == by_role["machine-call-evidence"][key]
                    for key in ("path", "bytes", "sha256")),
                "optional external source evidence differs from the inventoried machine evidence")
    return documents, snapshot_blobs, missing_optional


def git(root, *args, data=None):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_NO_REPLACE_OBJECTS="1",
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    return subprocess.run(["git", "--literal-pathspecs", *args], cwd=root, env=env, input=data,
                          capture_output=True, timeout=30, check=False)


def object_types(root, oids):
    if not oids:
        return {}
    query = ("\n".join(sorted(set(oids))) + "\n").encode("ascii")
    result = git(root, "cat-file", "--batch-check=%(objectname) %(objecttype)", data=query)
    require(result.returncode == 0, "Git object inspection failed")
    return dict(line.split() for line in result.stdout.decode("ascii").splitlines())


def history_gaps(root, source, paths, snapshot_blobs=None):
    commit, tree = source["commit"], source["tree"]
    require(OID.fullmatch(commit) and OID.fullmatch(tree), "invalid history object ID")
    types = object_types(root, (commit, tree))
    if types[commit] == "missing":
        return [f"commit {commit} is unavailable (expected tree {tree})"]
    require(types[commit] == "commit", f"object {commit} is not a commit")
    result = git(root, "cat-file", "commit", commit)
    match = re.match(rb"tree ([0-9a-f]{40})\n", result.stdout)
    require(result.returncode == 0 and match, f"cannot read commit {commit}")
    actual_tree = match[1].decode()
    require(actual_tree == tree, f"commit {commit} has tree {actual_tree}, expected {tree}")
    if types[tree] == "missing":
        return [f"root tree {tree} for commit {commit} is unavailable"]
    require(types[tree] == "tree", f"object {tree} is not a tree")

    for path in paths:
        safe_path(path)
    # The component verifier needs the entire tree hierarchy. A study snapshot
    # check needs only the paths to its inventory files.
    args = ["ls-tree", "-r", "-t", "-z", tree]
    if snapshot_blobs is not None:
        args += ["--", *paths]
    result = git(root, *args)
    entries = {}
    for record in result.stdout.rstrip(b"\0").split(b"\0") if result.stdout else ():
        header, name = record.split(b"\t", 1)
        _, kind, oid = header.decode("ascii").split()
        entries[name] = (kind, oid)
    if result.returncode:
        trees = [oid for kind, oid in entries.values() if kind == "tree"]
        missing = [oid for oid, kind in object_types(root, trees).items() if kind == "missing"]
        return ([f"subtree {oid} for commit {commit} is unavailable" for oid in missing]
                or [f"tree hierarchy {tree} for commit {commit} cannot be read"])

    blobs = {}
    for path in paths:
        kind, oid = entries.get(path.encode(), (None, None))
        require(kind == "blob", f"required blob path {path} is absent from the tree of {commit}")
        if snapshot_blobs is not None:
            require(oid == snapshot_blobs[path], f"file differs from the study snapshot: {path}")
        blobs[path] = oid
    types = object_types(root, blobs.values())
    gaps = []
    for path, oid in blobs.items():
        if types[oid] == "missing":
            gaps.append(f"blob {oid} at {path} in commit {commit} is unavailable")
        else:
            require(types[oid] == "blob", f"object {oid} at {path} in commit {commit} is not a blob")
    return gaps


def component_paths(evidence):
    return sorted({".gitmodules", *(item["path"] for item in evidence["source"]["files"]),
                   *(item["path"] for item in evidence["inputs"].values())})


def verify_history(root, documents, snapshot_blobs):
    machine = documents["machine-call-evidence"]
    machine_gaps = history_gaps(root, machine["source"], component_paths(machine))
    external_gaps = ["external history unchecked because its optional evidence manifest is unavailable"]
    if "external-call-evidence" in documents:
        external = documents["external-call-evidence"]
        source_ref = Path(external["sourceEvidence"]["path"])
        paths = component_paths(external) + [source_ref.as_posix()]
        paths += [(source_ref.parent / item["path"]).as_posix() for item in machine["payloads"].values()]
        external_gaps = history_gaps(root, external["source"], sorted(paths)) + machine_gaps
    return {
        "study": history_gaps(root, STUDY, sorted(snapshot_blobs), snapshot_blobs),
        "machine": machine_gaps,
        "external": external_gaps,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-study-history", action="store_true")
    parser.add_argument("--require-external-history", action="store_true")
    args = parser.parse_args(argv)
    try:
        inventory = load_inventory()
        documents, snapshot_blobs, missing_optional = verify_files(ROOT, inventory)
        history = verify_history(ROOT, documents, snapshot_blobs)
    except InventoryError as error:
        print(f"inventory rejected: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, RecursionError, subprocess.SubprocessError) as error:
        print(f"inventory rejected: {type(error).__name__}", file=sys.stderr)
        return 1

    print(f"Inventory file commitments verified ({len(snapshot_blobs)} paths).")
    for path in missing_optional:
        print(f"Optional retained file unavailable: {path}")
    for name, gaps in history.items():
        print(f"{name} Git objects: {'unavailable' if gaps else 'available'}")
        for gap in gaps:
            print(f"  {gap}")
    print("Redistribution: unresolved. Inventory verification confers no scoring or release authority.")
    return int(bool(history["machine"] or (args.require_study_history and history["study"])
                    or (args.require_external_history and (missing_optional or history["external"]))))


if __name__ == "__main__":
    sys.exit(main())
