"""Reconstruct the register from the reviewed profile and authenticated ledger."""

from __future__ import annotations

from configparser import ConfigParser
from pathlib import PurePosixPath
import re

from .gitmeta import Metadata, canonical, relative_path, require, sha256, strict_json
from .ledger import Ledger, digest, exact_fields, once, reference


def project_path(parent, child):
    return f"{parent}/{relative_path(child)}"


def from_parent(parent, child):
    return project_path(str(PurePosixPath(parent).parent), child)


def metadata_status(role, source, **details):
    return reference(role, "published-metadata", [source], **details)


def input_manifest(metadata):
    corpus = metadata.read("corpus")
    require(corpus == metadata.read("registration_corpus"), "registration decisions differ by revision")
    metadata.read("evaluation")
    metadata.read("control_decision")
    screen = metadata.document("screen")
    quarantine = metadata.document("quarantine")
    registration = metadata.profile["revisions"]["registration"]
    require(screen["registration_commit"] == quarantine["registration_commit"] == registration,
            "profile registration differs from revision")
    groups = [group["id"] for group in quarantine["groups"]]
    require(len(set(groups)) == len(groups) and groups == metadata.profile["groups"],
            "missing, duplicate or substituted quarantine group")
    rules = quarantine["rules"]
    require(len(rules) == 7 and len(set(rules)) == 7, "missing or duplicate quarantine rule")
    return screen, quarantine


def toolchain(metadata, screen):
    profile = metadata.document("toolchain")
    packages = metadata.document("packages")
    observed = metadata.document("observed")
    require(profile["schema"] == packages["schema"] == 1 and observed["schema"] == 2,
            "unsupported toolchain metadata schema")
    bindings = observed["bindings"]
    for expected, role in (("packages", "packages"), ("profile", "toolchain")):
        pin = metadata.references[role]
        require(bindings[expected] == {"sha256": pin["sha256"], "size": pin["source"]["bytes"]},
                "observed toolchain lock input binding differs")
    index = screen["indexes"][profile["index"]["path"]]
    require(profile["index"] == {"path": profile["index"]["path"], "size": index["bytes"],
                                  "sha256": index["sha256"]}
            and profile["release"] == {"size": screen["inrelease"]["bytes"],
                                       "sha256": screen["inrelease"]["sha256"]}
            and profile["snapshot"] == screen["snapshot"].split("/dists/", 1)[0],
            "toolchain lock origin differs from screen")
    require({(k["name"], k["primary"], k["signer"], k["size"], k["sha256"]) for k in profile["keys"]}
            == {(name, k["primary"], k["signing"], k["bytes"], k["sha256"])
                for name, k in screen["keys"].items()}, "toolchain signing pins differ from screen")
    by_name = {p["name"]: p for p in packages["packages"]}
    for name, version in (profile["roots"] | profile["revision_choices"]).items():
        require(by_name[name]["version"] == version, "toolchain package choice differs from profile")
    require(all(package["origin"] == profile["origin"] for package in packages["packages"]),
            "package origin differs from toolchain profile")
    return packages["packages"], metadata_status(
        "known-development-or-toolchain", "observed", profile=profile, observations=observed,
        gap="Recorded tool identities and root digest. The installation and executable bytes were not read.",
    )


def select(value, steps):
    for step in steps:
        value = value[step]
    return value


def development(metadata, quarantine):
    groups = {group["id"]: group for group in quarantine["groups"]}
    source_locks, locks, declarations = [], {}, []
    for spec in sorted(metadata.profile["source_locks"], key=lambda value: value["role"]):
        role = spec["role"]
        group = groups[spec["group"]]
        path = select(group, spec["path_selector"])
        path = "/".join(path) if isinstance(path, list) else path
        lock = metadata.document(role, path)
        identity = select(group, spec["identity_selector"])
        version, revision = lock["oracle"]["version"], lock["revision"]
        if isinstance(identity, dict):
            matches = (identity["version"], identity["upstream_commit"]) == (version, revision["commit"])
        else:
            matches = (identity.partition(",")[0].split()[-1], identity.split()[-1]) == (version, revision["commit"])
        require(matches, "source lock differs from declared upstream identity")
        source_locks.append(metadata_status(
            "known-development-or-toolchain", role, group=spec["group"], observation=lock["oracle"],
            revision={key: revision[key] for key in ("commit", "repositoryUrl", "tag", "tagObject")},
            archive=lock["source"]["archive"], signature=lock["source"]["detachedSignature"],
            gap="Upstream pin from the published lock. Archive and tag contents were not read.",
        ))
        locks[role] = path
    for group in quarantine["groups"]:
        known = group.get("development_identities", [])
        if known or group["id"] in metadata.profile["unresolved_groups"]:
            declarations.append(metadata_status(
                "development-declaration", "quarantine", group=group["id"], observations=known,
                gap=metadata.profile["unresolved_groups"].get(
                    group["id"], "Version labels alone do not establish exact source or build identity."),
            ))
    return source_locks, locks, declarations


def history(metadata, locks):
    document = metadata.read("historical_review").decode("utf-8").splitlines()
    captures = []
    for spec in metadata.profile["historical_captures"]:
        if "line" in spec:
            statement = document[spec["line"] - 1]
            matches = re.findall(r"`(sha256:[0-9a-f]{64}|[0-9a-f]{64}|[0-9a-f]{40})`", statement)
            require(len(matches) == len(spec["commitment_names"]), "historical capture commitment shape differs")
        else:
            statement, matches = None, []
        paths = spec.get("opaque", [])
        if "relative_to_lock" in spec:
            parent = locks[spec["relative_to_lock"]]
            paths = paths + [from_parent(parent, path) for path in spec["lock_relative"]]
        objects = metadata.opaque("input", paths, "blob")
        commitments = {
            label: value
            for label, value in zip(spec.get("commitment_names", ()), matches, strict=True) if label
        }
        captures.append(reference(
            "prior-study-exposure", "published-capture-identity", ["historical_review"],
            id=spec["id"], decision_line=spec.get("line"), statement=statement,
            commitments=commitments,
            references=[objects[path] for path in sorted(objects)],
            gap=spec["gap"],
        ))
    return sorted(captures, key=lambda value: value["id"])


def prior_references(metadata, quarantine):
    resolved = {pin["source"]["path"]: role for role, pin in metadata.references.items()
                if pin["source"]["revision"] == metadata.profile["revisions"]["input"]}
    paths = {path for group in quarantine["groups"] for path in group["references"]}
    opaque = metadata.opaque("input", sorted(path for path in paths
                                            if "://" not in path and path not in resolved), "blob")
    result = []
    for path in sorted(paths):
        groups = sorted(group["id"] for group in quarantine["groups"] if path in group["references"])
        if path in resolved:
            result.append(metadata_status("quarantine-reference", resolved[path], groups=groups))
        elif path in opaque:
            result.append(reference("quarantine-reference", "git-blob", ["quarantine"],
                                    groups=groups, source=opaque[path]))
        else:
            result.append(reference("quarantine-reference", "citation", ["quarantine"],
                                    groups=groups, source=path,
                                    gap="Citation retained without claims about referenced contents."))
    return result


def archival(metadata, quarantine):
    spec = metadata.profile["archival"]
    manifest = metadata.document("archival")
    require(manifest["schemaVersion"] == 1, "unsupported archival manifest schema")
    base = metadata.references["archival"]["source"]["path"]
    sources, binaries, fixture_ids, records = {}, {}, set(), []
    for fixture in manifest["fixtures"]:
        identifier = fixture["id"]
        require(identifier not in fixture_ids, "duplicate archival fixture")
        fixture_ids.add(identifier)
        primary = {"path": fixture["source"], "sha256": fixture["sourceSha256"]}
        per_fixture = {}
        for entry in fixture.get("sourceFiles", [primary]):
            once(per_fixture, entry["path"], digest(entry["sha256"]), "archival source path")
        require(per_fixture.get(primary["path"]) == digest(primary["sha256"]),
                "primary archival source missing or substituted")
        units = fixture.get("translationUnits", [primary["path"]])
        require(len(set(units)) == len(units) and set(units) <= per_fixture.keys(),
                "archival translation units differ from source paths")
        for path, hashed in per_fixture.items():
            once(sources, path, hashed, "archival source across fixtures")
        variants = {}
        for binary in fixture["binaries"]:
            once(variants, binary["path"], binary, "archival binary variant")
            once(binaries, binary["path"], digest(binary["sha256"]), "archival binary across fixtures")
        require(len(variants) == spec["variants_per_fixture"], "archival variant count differs")
        records.append((fixture, per_fixture, variants))
    groups = {group["id"]: group for group in quarantine["groups"]}
    require(fixture_ids == set(groups[spec["group"]]["development_identities"])
            and len(sources) == spec["sources"] and len(binaries) == spec["binaries"]
            and not sources.keys() & binaries.keys(), "archival fixture coverage differs")
    require(set(spec["required_sources"]) <= sources.keys(), "required archival source/header missing")
    objects = metadata.opaque("input", [from_parent(base, path) for path in sources | binaries], "blob")
    fixtures = []
    for fixture, per_fixture, variants in sorted(records, key=lambda record: record[0]["id"]):
        source_refs = []
        for path, hashed in sorted(per_fixture.items()):
            source_refs.append({"path": path, "sha256": hashed,
                                "source": objects[from_parent(base, path)]})
        variant_refs = []
        for path, item in sorted(variants.items()):
            variant_refs.append(item | {"source": objects[from_parent(base, path)]})
        fields = {key: value for key, value in fixture.items() if key not in ("sourceFiles", "binaries")}
        fixtures.append(fields | {"source_files": source_refs, "binaries": variant_refs})
    return reference("known-development-or-toolchain", "manifest-sha256-and-opaque-git-blobs",
                     ["archival", "quarantine"], fixtures=fixtures,
                     manifest={key: value for key, value in manifest.items() if key != "fixtures"},
                     gap="Manifest hashes retained as declarations. Fixture source and binary bytes were not read.")


def authored(metadata):
    control = metadata.document("authored_control")
    spec = metadata.profile["authored"]
    require(control["schema"] == 1 and control["source_comment"] == spec["source_comment"],
            "authored control citation differs")
    files = {}
    for row in control["sources"]:
        exact_fields(row, {"path", "sha256"}, "authored control source")
        once(files, row["path"], digest(row["sha256"]), "authored control source")
    require(set(files) == set(spec["sources"]), "two-file control source coverage differs")
    caller = control["caller"]
    require({target["unit"] for target in control["targets"]} | {caller["unit"]} == files.keys(),
            "authored control caller and target units differ")
    base = metadata.references["authored_control"]["source"]["path"]
    objects = metadata.opaque("code", [from_parent(base, path) for path in files], "blob")
    related = metadata.opaque("code", [from_parent(base, path)
                                      for path in spec.get("opaque_siblings", ())], "blob")
    return reference("known-development-or-toolchain", "control-sha256-and-opaque-git-blobs",
                     ["control_decision", "authored_control"],
                     source=spec["citation"], metadata=control,
                     source_files=[{"path": path, "sha256": hashed,
                                    "source": objects[from_parent(base, path)]}
                                   for path, hashed in sorted(files.items())],
                     related_references=[related[path] for path in sorted(related)],
                     gap="Authored source identities from corroborating metadata. Source bytes were not read.")


def fixtures(metadata):
    spec = metadata.profile["fixture_trees"]
    paths = list(spec)
    trees = metadata.opaque("input", paths, "tree")
    revision = metadata.profile["revisions"]["input"]
    result = []
    for path in sorted(paths):
        children = []
        expected = spec[path]["blobs"]
        if expected is not None:
            nodes = metadata.git.objects(revision, [path], children=True)
            children = [node.reference(revision) for name, node in sorted(nodes.items())
                        if name.startswith(path + "/")]
            require(len(children) == expected and all(
                node["type"] == "blob" and node["mode"] in ("100644", "100755") for node in children),
                "repaired fixture tree coverage differs")
        result.append(reference(
            "known-development-or-toolchain", "git-tree", ["input-revision"],
            source=trees[path], children=children, gap=spec[path]["gap"],
        ))
    return result


def gitlink(metadata):
    data = metadata.read("gitmodules")
    declarations = ConfigParser(interpolation=None)
    declarations.read_string(data.decode("utf-8"))
    spec = metadata.profile["gitlink"]
    section = f'submodule "{spec["path"]}"'
    require(declarations.sections() == [section] and not declarations.defaults()
            and dict(declarations[section]) == {"path": spec["path"], "url": spec["url"]},
            "submodule declaration differs from pin")
    obj = metadata.opaque("input", [spec["path"]], "commit")[spec["path"]]
    require(obj["mode"] == spec["mode"] == "160000" and obj["oid"] == spec["commit"], "gitlink differs from pin")
    return reference("known-development-or-toolchain", "gitlink-commit", ["gitmodules", "input-revision"],
                     source=obj, url=spec["url"], child_contents="unresolved",
                     gap="Superproject pointer and URL verified. Child tree and contents remain unresolved.")


def reconstruct(git, profile_bytes, stream):
    """Rebuild all records. The profile is the reviewed input, never the output under verification."""
    profile = strict_json(profile_bytes)
    require(profile["schema"] == 1, "unsupported identity register profile")
    trees = {name: {"commit": revision, "tree": git.revision(revision)}
             for name, revision in sorted(profile["revisions"].items())}
    metadata = Metadata(git, profile)
    screen, quarantine = input_manifest(metadata)
    packages, toolchain_entry = toolchain(metadata, screen)
    locks, lock_paths, declarations = development(metadata, quarantine)
    captures = history(metadata, lock_paths)
    archive = archival(metadata, quarantine)
    control = authored(metadata)
    fixture_trees = fixtures(metadata)
    pointer = gitlink(metadata)
    refs = prior_references(metadata, quarantine)
    ledger = Ledger(profile["enumeration"], screen, quarantine, packages).read(stream)
    return canonical({
        "schema": "call-pair-identity-register-v1",
        "scope": "Pre-screen development and toolchain comparison references, dependency observations, and name leads.",
        "attestation": {
            "structure": "verified-against-pinned-metadata", "completeness": "withheld",
            "readiness": "withheld", "authority": "none", "commitment": "unauthorized",
            "witness": "unattested", "rights": "unresolved", "eligibility": "undecided",
            "gaps": profile["readiness_gaps"],
        },
        "profile": {"role": "input-binding", "commitment_kind": "sha256",
                    "access": "metadata-verified", "bytes": len(profile_bytes),
                    "sha256": sha256(profile_bytes)},
        "revisions": trees,
        "metadata": metadata.references,
        "quarantine": quarantine,
        "quarantine_references": refs,
        "ledger": reference("unranked-enumeration-input", "full-file-sha256", ["enumeration-evidence"],
                            **profile["enumeration"]["ledger"], row_types=profile["enumeration"]["row_types"],
                            scope="Every input row, including all source exclusions."),
        "citations": profile["citations"],
        "upstream_source_locks": locks,
        "development_declarations": declarations,
        "toolchain_observation": toolchain_entry,
        "prior_exposure": captures,
        "archival_fixtures": archive,
        "authored_control": control,
        "fixture_trees": fixture_trees,
        "gitlink": pointer,
        **ledger,
    })
