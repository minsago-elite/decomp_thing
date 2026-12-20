"""Reconstruct unranked membership and package-to-source joins."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import re

from ..screen.enumerate import (
    C_SUFFIXES, CPP_SUFFIXES, LIMIT, NAME, POLICY, REBUILD, SOURCE_REF, entry_id,
)
from .gitmeta import canonical, require, sha256, strict_json


SOURCE_CORE = ("name", "version", "directory", "descriptors", "components", "auxiliary",
               "compressed_bytes", "metadata_problems")
BINARY_CORE = ("name", "version", "architecture", "section", "filename", "bytes", "sha256",
               "source_field", "source_name", "source_version", "source_join_kind",
               "binary_only_rebuild")
SOURCE_FIELDS = set(SOURCE_CORE) | {
    "type", "row_id", "entry_id", "occurrences", "source_contents_name", "provisional_language",
    "screen_candidate", "reasons", "binary_rows", "program_binary_rows", "quarantine_exposure",
    "quarantine_name_matches", "component_disposition",
}
BINARY_FIELDS = set(BINARY_CORE) | {
    "type", "row_id", "occurrences", "source_rows", "source_join", "contents_join",
}
HEX64 = re.compile(r"[0-9a-f]{64}")


def once(mapping, key, value, label):
    require(key not in mapping, f"duplicate {label}")
    mapping[key] = value


def exact_fields(row, fields, label):
    require(row.keys() == fields, f"unexpected or missing fields in {label}")


def count(value):
    require(type(value) is int and value >= 0, "invalid byte or row count")
    return value


def digest(value):
    require(isinstance(value, str) and HEX64.fullmatch(value), "invalid SHA-256 field")
    return value


def row_outline(row, keys):
    return {key: row[key] for key in keys}


def row_identity(row, body):
    require(row["row_id"] == sha256(canonical(body)), "ledger row identity differs")
    require(count(row["occurrences"]) > 0, "row occurrence count is zero")


def package_identity(row, *, lock=False):
    return (row["name"], row["version"], row["architecture"],
            row["path" if lock else "filename"], count(row["size" if lock else "bytes"]),
            digest(row["sha256"]))


def reference(role, kind, evidence, **fields):
    return {"role": role, "commitment_kind": kind, "access": "metadata-only",
            "evidence": evidence, **fields}


def check_input(row, screen, quarantine):
    signers = sorted([key["primary"], key["signing"]] for key in screen["keys"].values())
    require(row == {"type": "inputs", "schema": "call-pair-screen-enumeration-v1",
                    "registration": screen, "quarantine": quarantine, "signers": signers,
                    "policy": strict_json(canonical(POLICY))},
            "ledger inputs differ from the pinned enumeration policy, profiles or signers")


def source_paths(row):
    exact_fields(row, {"type", "name", "appearances", "c", "cpp", "paths"}, "source contents")
    paths = set()
    for raw in row["paths"]:
        path = raw.encode("utf-8") if isinstance(raw, str) else bytes.fromhex(raw["bytes_hex"])
        require(path not in paths and not path.startswith(b"debian/")
                and path.endswith(C_SUFFIXES + CPP_SUFFIXES), "invalid or duplicate source path")
        paths.add(path)
    c = sum(path.endswith(C_SUFFIXES) for path in paths)
    cpp = len(paths) - c
    require((c, cpp) == (row["c"], row["cpp"]), "source Contents language counts differ")
    return c, cpp


def source_row(row):
    exact_fields(row, SOURCE_FIELDS, "source row")
    require(NAME.fullmatch(row["name"].encode()) and row["version"]
            and not any(char.isspace() for char in row["version"]), "invalid source name or version")
    descriptors = row["descriptors"]
    framed = None
    if len(descriptors) == 1:
        framed = entry_id(row["name"], row["version"], digest(descriptors[0]["sha256"]))
    require(row["entry_id"] == framed, "framed source entry ID differs")
    require(row["component_disposition"] is None, "ledger contains a graph disposition")
    row_identity(row, row_outline(row, SOURCE_CORE) | {"entry_id": framed})
    # Full source metadata remains bound by the ledger, but is not kept in memory.
    return {key: row[key] for key in SOURCE_FIELDS - {"type", "auxiliary", "components"}}


def binary_row(row):
    exact_fields(row, BINARY_FIELDS, "binary row")
    require(NAME.fullmatch(row["name"].encode()) and row["version"]
            and not any(char.isspace() for char in row["version"]), "invalid binary name or version")
    package_identity(row)
    row_identity(row, row_outline(row, BINARY_CORE))
    declaration = row["source_field"]
    parsed = SOURCE_REF.fullmatch(declaration) if declaration is not None else None
    explicit = None
    if parsed:
        name, explicit = parsed.groups()
        join_kind = "explicit_version" if explicit else "implicit_version"
    elif declaration is None:
        name, join_kind = row["name"], "implicit_name_and_version"
    else:
        name, join_kind = None, "malformed_source"
    version = (explicit or row["version"]) if name else None
    rebuild = bool(explicit and explicit != row["version"] and REBUILD.sub("", row["version"]) == explicit)
    require((row["source_name"], row["source_version"], row["source_join_kind"],
             row["binary_only_rebuild"]) == (name, version, join_kind, rebuild),
            "binary source declaration or rebuild marker differs")


def check_source(row, versions, contents, reverse, programs, patterns):
    key = row["row_id"]
    name = row["name"]
    c, cpp = contents[name]
    matches = [group for group, expressions in patterns
               if any(expression.fullmatch(name) for expression in expressions)]
    require(row["quarantine_name_matches"] == matches
            and row["quarantine_exposure"] == ("name_indication" if matches else "unresolved"),
            "ledger name indication differs from the fixed patterns")
    require(row["source_contents_name"] == name, "source Contents owner differs")
    for field, linked in (("binary_rows", reverse), ("program_binary_rows", programs)):
        require(len(row[field]) == len(linked[key]) and set(row[field]) == linked[key],
                f"source {field} reverse mapping differs")
    reasons = set(row["metadata_problems"])
    if len(versions.by_version[name, row["version"]]) > 1:
        reasons.add("ambiguous_source_identity")
    if c + cpp and versions.name_counts[name] > 1:
        reasons.add("ambiguous_source_contents_version")
    if not c + cpp:
        reasons.add("no_qualifying_source_paths")
    if not reverse[key]:
        reasons.add("no_resolved_amd64_binary")
    if not programs[key]:
        reasons.add("no_resolved_amd64_program_path")
    if count(row["compressed_bytes"]) > LIMIT:
        reasons.add("compressed_size_over_limit")
    language = None
    if c + cpp and versions.name_counts[name] == 1:
        language = "C" if c > cpp else "C++"
    require(row["reasons"] == sorted(reasons) and row["provisional_language"] == language
            and row["screen_candidate"] is (not reasons), "source outcome or provisional language differs")
    return matches, language, reasons


class SourceIndex:
    def __init__(self):
        self.by_version = defaultdict(list)
        self.name_counts = Counter()

    def add(self, row):
        name, version = row["name"], row["version"]
        self.by_version[name, version].append(row)
        self.name_counts[name] += 1


@dataclass
class Ledger:
    expected: dict
    screen: dict
    quarantine: dict
    packages: list

    def read(self, stream):
        locked = {}
        locked_names = {}
        for package in self.packages:
            once(locked, package_identity(package, lock=True), package, "locked package")
            once(locked_names, package["name"], (package["version"], package["architecture"]),
                 "locked package name")
        pin = self.expected["ledger"]
        require(stream.seek(0, 2) == pin["bytes"], "ledger size differs from pin")
        stream.seek(0)
        require(hashlib.file_digest(stream, "sha256").hexdigest() == pin["sha256"],
                "ledger SHA-256 differs from pin")
        stream.seek(0)

        sources, contents, claims, binaries = {}, {}, {}, {}
        versions = SourceIndex()
        types = Counter()
        check_hash = hashlib.sha256()
        for line in stream:
            check_hash.update(line)
            require(line.endswith(b"\n"), "ledger record lacks final LF")
            row = strict_json(line)
            kind = row["type"]
            types[kind] += 1
            if kind == "source":
                source = source_row(row)
                once(sources, source["row_id"], source, "source row")
                versions.add(source)
            elif kind == "binary":
                binary_row(row)
                once(binaries, row["row_id"], row, "binary row")
            elif kind == "source_contents":
                once(contents, row["name"], source_paths(row), "source Contents owner")
            elif kind == "binary_contents":
                exact_fields(row, {"type", "name", "claims", "status"}, "binary Contents")
                once(claims, row["name"], (bool(row["claims"]), row["status"]), "binary Contents owner")
            elif kind == "inputs":
                check_input(row, self.screen, self.quarantine)
            elif kind == "counts":
                declared = row
            else:
                raise ValueError("unexpected ledger row type")
        require(check_hash.hexdigest() == pin["sha256"], "ledger changed during verification")
        require(types["inputs"] == types["counts"] == 1 and types == self.expected["row_types"],
                "ledger population differs from pin")

        reverse, programs, binary_tallies, locked_rows, extra_rows = self.join_binaries(
            binaries, claims, versions, locked, locked_names,
        )
        membership, leads, source_tallies = self.reconcile_sources(
            sources, versions, contents, reverse, programs,
        )
        for field, value in (binary_tallies | source_tallies).items():
            require(declared[field] == value, f"declared ledger count differs: {field}")
        coverage = row_outline(declared, self.expected["counts"])
        require(coverage == self.expected["counts"], "ledger count pin differs")
        provisional_leads = {
            "pattern": sum(bool(row["matched_groups"]) and row["provisional_member"] for row in leads),
            "additional": sum(row["additional"] and row["provisional_member"] for row in leads),
        }
        require(provisional_leads == self.expected["provisional_leads"],
                "provisional source-name lead tallies differ from pin")
        return {
            "ledger_coverage": coverage | {
                "source_name_leads": len(leads),
                "pattern_group_tallies": self.expected["pattern_groups"],
                "provisional_source_name_leads": provisional_leads,
            },
            "membership": membership, "source_name_leads": leads,
            **self.join_register(locked_rows, extra_rows),
        }

    def join_binaries(self, binaries, claims, versions, locked, locked_names):
        binary_names = Counter(row["name"] for row in binaries.values())
        require(all(name in claims and claims[name][1] == "name_in_packages" for name in binary_names)
                and all(status == "missing_binary_name" for name, (_, status) in claims.items()
                        if name not in binary_names), "binary Contents population differs")
        reverse, programs = defaultdict(set), defaultdict(set)
        arches, source_joins, contents_joins = Counter(), Counter(), Counter()
        locked_rows, leads = {}, []
        extra = self.expected["additional_binary_names"]
        for key, row in binaries.items():
            name, arch = row["name"], row["architecture"]
            version = row["source_name"], row["source_version"]
            matches = versions.by_version.get(version, ())
            require(row["source_rows"] == sorted(source["row_id"] for source in matches),
                    "binary source_rows differs from exact source-version join")
            if arch != "amd64":
                source_join = "non_amd64"
            elif version[0] is None:
                source_join = "malformed_source"
            elif len(matches) > 1:
                source_join = "ambiguous_source"
            elif not matches:
                source_join = "missing_source_version"
            elif matches[0]["entry_id"] is None:
                source_join = "unresolved_descriptor"
            else:
                source_join = "resolved"
                reverse[matches[0]["row_id"]].add(key)
            if not claims[name][0]:
                attribution = "no_installed_program_path"
            elif binary_names[name] != 1:
                attribution = "ambiguous_binary_name"
            elif arch != "amd64":
                attribution = "non_amd64"
            else:
                attribution = "amd64_path_claims"
            if source_join == "resolved" and attribution == "amd64_path_claims":
                programs[matches[0]["row_id"]].add(key)
            require((row["source_join"], row["contents_join"]) == (source_join, attribution),
                    "binary source or Contents join differs")
            arches[arch] += 1
            source_joins[source_join] += 1
            contents_joins[attribution] += 1

            is_extra = re.fullmatch(extra, name) is not None
            is_locked = locked_names.get(name) == (row["version"], arch)
            if not is_locked and not is_extra:
                continue
            require(len(matches) == 1 and matches[0]["entry_id"] is not None,
                    "reference binary lacks a unique descriptor-bearing source")
            if is_locked:
                package = locked.get(package_identity(row))
                require(package is not None and package["source"] == {"name": version[0], "version": version[1]},
                        "binary differs from exact lock identity or source")
                once(locked_rows, name, (row, matches[0]), "binary binding")
            if is_extra:
                leads.append((row, matches[0]))
        require(locked_rows.keys() == locked_names.keys(), "missing locked binary binding")
        return reverse, programs, {
            "binary_names": len(binary_names),
            "binary_rows": len(binaries),
            "binary_paragraphs": sum(row["occurrences"] for row in binaries.values()),
            "binary_only_rebuilds": sum(row["binary_only_rebuild"] for row in binaries.values()),
            "binary_architectures": arches, "binary_source_joins": source_joins,
            "binary_contents_joins": contents_joins,
        }, locked_rows, leads

    def reconcile_sources(self, sources, versions, contents, reverse, programs):
        require(versions.name_counts.keys() <= contents.keys(), "missing source Contents owner")
        require(not versions.name_counts.keys() & set(self.expected["absent_source_names"]),
                "unexpected separate source for a binary-only lead")
        patterns = [(group["id"], [re.compile(p) for p in group.get("source_name_patterns", ())])
                    for group in self.quarantine["groups"]]
        candidates, leads = {}, []
        outcome_counts, exclusions, group_counts, additional = (Counter() for _ in range(4))
        extra_names = self.expected["additional_sources"]
        for row in sources.values():
            matches, language, reasons = check_source(row, versions, contents, reverse, programs, patterns)
            if reasons:
                exclusions.update(reasons)
                outcome_counts[" ".join(sorted(reasons))] += 1
            else:
                once(candidates, row["entry_id"], language, "candidate entry")
                outcome_counts["screen_candidate"] += 1
            name = row["name"]
            if matches or name in extra_names:
                require(row["entry_id"] and len(versions.by_version[name, row["version"]]) == 1,
                        "source-name lead lacks an unambiguous descriptor identity")
                group_counts.update(matches)
                if name in extra_names:
                    additional[name] += 1
                leads.append(reference("source-name-lead", "framed-source-entry",
                                       ["ledger", "quarantine" if matches else "additional-leads-ruling"],
                                       **source_identity(row), matched_groups=matches,
                                       additional=name in extra_names,
                                       provisional_language=language, provisional_member=not reasons))
        require(group_counts == self.expected["pattern_groups"]
                and additional == dict.fromkeys(extra_names, 1)
                and len(leads) == self.expected["source_leads"],
                "source-name lead coverage differs from pin")
        membership = hashlib.sha256()
        by_language = Counter({"C": 0, "C++": 0})
        records = []
        for identifier, language in sorted(candidates.items()):
            membership.update(bytes.fromhex(identifier) + b"\t" + language.encode("ascii") + b"\n")
            by_language[language] += 1
            records.append({"entry_id": identifier, "language": language})
        require(membership.hexdigest() == self.expected["membership_sha256"],
                "provisional membership SHA-256 differs from pin")
        return reference("provisional-membership", "framed-membership-sha256", ["ledger"],
                         sha256=membership.hexdigest(), by_language=by_language, entries=records), sorted(
            leads, key=lambda v: (v["name"], v["version"], v["row_id"]),
        ), {
            "source_names": len(versions.name_counts), "source_rows": len(sources),
            "source_paragraphs": sum(row["occurrences"] for row in sources.values()),
            "excluded_source_rows": len(sources) - len(records), "screen_candidates": by_language,
            "source_exclusion_reasons": exclusions, "source_outcomes": outcome_counts,
        }

    def join_register(self, locked, leads):
        scope = self.expected["locked"]
        anchors = scope["anchors"]
        by_anchor, locked_sources = Counter(), {}
        packages = []
        for name, (row, source) in sorted(locked.items()):
            source_name = source["name"]
            is_anchor = source_name in anchors
            roles = "known-development-or-toolchain" if is_anchor else "dependency-observation"
            if is_anchor:
                by_anchor[source_name] += 1
                require(source["version"] == anchors[source_name]["version"],
                        "locked toolchain anchor version differs")
            locked_sources[source["row_id"]] = reference(
                roles, "framed-source-entry", ["packages", "ledger"], **source_identity(source),
                matched_groups=source["quarantine_name_matches"],
                provisional_member=source["screen_candidate"],
            )
            packages.append(binary_reference(roles, row, source, ["packages", "ledger"]))
        non_amd64 = {row["name"]: row["architecture"] for row, _ in locked.values()
                     if row["architecture"] != "amd64"}
        dependency_provisionals = sum(item["role"] == "dependency-observation"
                                      and item["provisional_member"] for item in locked_sources.values())
        require(len(packages) == scope["binaries"] and len(locked_sources) == scope["source_versions"]
                and sum(item["bytes"] for item in packages) == scope["bytes"]
                and sum(item["binary_only_rebuild"] for item in packages) == scope["rebuilds"]
                and by_anchor == {name: spec["binaries"] for name, spec in anchors.items()}
                and sum(item["role"] == "known-development-or-toolchain"
                        for item in locked_sources.values()) == len(anchors)
                and non_amd64 == scope["non_amd64"]
                and dependency_provisionals == scope["dependency_provisionals"],
                "locked toolchain coverage differs from pin")
        additional = []
        lead_sources = Counter()
        for row, source in sorted(leads, key=lambda pair: package_identity(pair[0])):
            require(row["architecture"] == "all", "additional binary lead architecture differs")
            lead_sources[source["name"]] += 1
            additional.append(binary_reference("source-name-lead", row, source,
                                               ["ledger", "additional-leads-ruling"]))
        require(lead_sources == self.expected["additional_binary_sources"]
                and len({r["source"]["row_id"] for r in additional}) == len(lead_sources)
                and len({r["name"] for r in additional}) == len(additional),
                "additional binary lead joins differ from pin")
        return {"locked_coverage": {
                    "known_source_versions": len(anchors),
                    "known_binaries": sum(by_anchor.values()),
                    "dependency_source_versions": len(locked_sources) - len(anchors),
                    "dependency_binaries": len(packages) - sum(by_anchor.values()),
                    "dependency_provisional_sources": dependency_provisionals,
                    "binary_only_rebuilds": scope["rebuilds"], "bytes": scope["bytes"],
                    "anchor_binary_tallies": by_anchor, "locked_non_amd64": non_amd64,
                },
                "locked_packages": packages, "locked_sources": sorted(
                    locked_sources.values(), key=lambda v: (v["name"], v["version"], v["row_id"])),
                "additional_binary_leads": additional}


def source_identity(row):
    return row_outline(row, ("name", "version", "row_id", "entry_id", "directory")) | {
        "descriptor": row["descriptors"][0],
    }


def binary_reference(role, binary, source, evidence):
    return reference(role, "binary-and-framed-source", evidence, source=source_identity(source),
                     **row_outline(binary, ("name", "version", "architecture", "filename", "bytes",
                                            "sha256", "row_id", "source_rows", "source_join",
                                            "source_field", "source_join_kind", "binary_only_rebuild")))
