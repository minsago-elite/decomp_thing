"""Conserve the metadata populations and enumerate unranked source entries."""

from __future__ import annotations

from collections import Counter, defaultdict
import gzip
import hashlib
import json
import lzma
import re
import struct

from .inputs import BINARY_CONTENTS, HEX, PACKAGES, SOURCE_CONTENTS, SOURCES


LIMIT = 8 * 1024 * 1024
C_SUFFIXES = (b".c",)
CPP_SUFFIXES = (b".C", b".cc", b".cpp", b".cxx")
COMPRESSED_SUFFIXES = (".gz", ".xz", ".bz2", ".lzma", ".zst")
NAME = re.compile(rb"[a-z0-9][a-z0-9+.\-]*")
SOURCE_REF = re.compile(r"([a-z0-9][a-z0-9+.\-]*)(?: \(([^()\s]+)\))?")
REBUILD = re.compile(r"\+b[1-9][0-9]*$")

POLICY = {
    "compressed_limit": LIMIT,
    "compressed_suffixes": COMPRESSED_SUFFIXES,
    "descriptor_suffix": ".dsc",
    "auxiliary_suffix": ".asc",
    "component_identity": "distinct SHA-256 and byte count, all indexed filenames retained",
    "architecture": "amd64",
    "installed_path_prefix": "/usr/bin/",
    "source_join": "exact name and explicit Source version, else exact binary version",
    "contents_join": "source and binary names without a version; ambiguous ownership is unresolved",
    "c_suffixes": [".c"],
    "cpp_suffixes": [".C", ".cc", ".cpp", ".cxx"],
    "packaging_prefix": "debian/",
    "positive_tie": "C++",
    "ordering": "source name, exact version, descriptor hex, then canonical source record; UTF-8 byte order",
}


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def entry_id(name, version, descriptor):
    fields = [item.encode("utf-8") for item in (name, version, descriptor)]
    return b"".join(struct.pack(">Q", len(field)) + field for field in fields).hex()


def paragraphs(stream, selected):
    fields = {}
    field = None
    for raw in stream:
        line = raw.rstrip(b"\n")
        if not line:
            if fields:
                yield fields
                fields = {}
            field = None
        elif line.startswith((b" ", b"\t")):
            if field in fields:
                fields[field].append(line.strip().decode("utf-8"))
        else:
            field, sep, value = line.partition(b":")
            if not sep or field in fields:
                raise ValueError(f"invalid control field: {field!r}")
            if field in selected:
                fields[field] = [value.strip().decode("utf-8")]
    if fields:
        yield fields


def identity(fields):
    name, = fields[b"Package"]
    version, = fields[b"Version"]
    if not NAME.fullmatch(name.encode("utf-8")) or not version or any(c.isspace() for c in version):
        raise ValueError(f"invalid package identity: {name!r}, {version!r}")
    return name, version


def checksum(digest):
    if not HEX.fullmatch(digest):
        raise ValueError(f"invalid SHA-256: {digest!r}")
    return digest.lower()


def byte_count(value):
    if not value.isascii() or not value.isdecimal():
        raise ValueError(f"invalid byte count: {value!r}")
    return int(value)


def source_records(stream):
    selected = {b"Package", b"Version", b"Directory", b"Checksums-Sha256"}
    for fields in paragraphs(stream, selected):
        name, version = identity(fields)
        directory, = fields[b"Directory"]
        first, *files = fields.get(b"Checksums-Sha256", [""])
        if first:
            raise ValueError(f"{name}: unexpected inline Checksums-Sha256")
        filenames = defaultdict(set)
        descriptors = []
        components = {}
        auxiliary = []
        problems = set()
        digest_sizes = defaultdict(set)
        checksums = Counter(
            (checksum(digest), byte_count(size), filename)
            for digest, size, filename in (line.split() for line in files)
        )
        for (digest, size, filename), occurrences in sorted(checksums.items()):
            row = {"filename": filename, "sha256": digest, "bytes": size,
                   "occurrences": occurrences}
            content = row["sha256"], row["bytes"]
            filenames[filename].add(content)
            digest_sizes[row["sha256"]].add(row["bytes"])
            if filename.endswith(".dsc"):
                descriptors.append(row)
            elif filename.endswith(COMPRESSED_SUFFIXES):
                components.setdefault(content, []).append(row)
            else:
                auxiliary.append(row)
                if not filename.endswith(".asc"):
                    problems.add("unknown_source_component")
        if any(len(rows) != 1 for rows in filenames.values()) or any(
            len(sizes) != 1 for sizes in digest_sizes.values()
        ):
            problems.add("conflicting_source_component")
        if len(descriptors) != 1:
            problems.add("missing_descriptor" if not descriptors else "ambiguous_descriptor")
        if not components:
            problems.add("missing_compressed_component")
        yield {
            "name": name, "version": version, "directory": directory,
            "descriptors": descriptors,
            "components": [{"bytes": size, "sha256": digest, "files": components[digest, size]}
                           for digest, size in sorted(components)],
            "auxiliary": auxiliary,
            "compressed_bytes": sum(size for _, size in components),
            "metadata_problems": sorted(problems),
        }


def binary_records(stream):
    selected = {b"Package", b"Version", b"Source", b"Architecture", b"Section",
                b"Filename", b"Size", b"SHA256"}
    for fields in paragraphs(stream, selected):
        name, version = identity(fields)
        architecture, = fields[b"Architecture"]
        section, = fields[b"Section"]
        filename, = fields[b"Filename"]
        digest, = fields[b"SHA256"]
        size, = fields[b"Size"]
        declaration, = fields.get(b"Source", [None])
        source = SOURCE_REF.fullmatch(declaration) if declaration is not None else None
        if source:
            source_name, explicit = source.groups()
            join_kind = "explicit_version" if explicit is not None else "implicit_version"
        else:
            source_name, explicit = (name, None) if declaration is None else (None, None)
            join_kind = "implicit_name_and_version" if declaration is None else "malformed_source"
        yield {
            "name": name, "version": version, "architecture": architecture, "section": section,
            "filename": filename, "bytes": byte_count(size), "sha256": checksum(digest),
            "source_field": declaration, "source_name": source_name,
            "source_version": (explicit or version) if source_name else None, "source_join_kind": join_kind,
            "binary_only_rebuild": (
                explicit is not None and explicit != version and REBUILD.sub("", version) == explicit
            ),
        }


def group_records(records):
    """Collapse identical metadata records while conserving paragraph counts."""
    grouped = defaultdict(Counter)
    for row in records:
        grouped[row["name"]][encoded(row)] += 1
    return {name: [(json.loads(row), count) for row, count in sorted(variants.items())]
            for name, variants in sorted(grouped.items())}


def show_path(path):
    try:
        return path.decode("utf-8")
    except UnicodeDecodeError:
        return {"bytes_hex": path.hex()}


def source_contents(stream, names):
    """Read the tab-separated source Contents index, preserving filename bytes."""
    names = {name.encode("utf-8"): name for name in names}
    paths = defaultdict(set)
    appearances = defaultdict(Counter)
    counts = Counter()
    unparsed = Counter()
    unknown = Counter()
    for line in stream:
        counts["rows"] += 1
        path, delim, owners = line.rstrip(b"\n").rpartition(b"\t")
        owners = owners.split(b",")
        if not delim or not path or not all(NAME.fullmatch(owner) for owner in owners):
            unparsed[hashlib.sha256(line).hexdigest()] += 1
            continue
        language = "other"
        if path.endswith(C_SUFFIXES):
            language = "C"
        elif path.endswith(CPP_SUFFIXES):
            language = "C++"
        if language != "other" and path.startswith(b"debian/"):
            language = "packaging"

        for owner in owners:
            name = names.get(owner)
            if name is None:
                unknown[owner.decode("ascii")] += 1
                continue
            appearances[name][language] += 1
            if language in {"C", "C++"}:
                paths[name].add(path)
        counts["owner_links"] += len(owners)
    counts["unparsed_rows"] = sum(unparsed.values())
    counts["unmatched_owner_links"] = sum(unknown.values())
    counts["known_owner_links"] = counts["owner_links"] - counts["unmatched_owner_links"]
    return paths, appearances, counts, unparsed, unknown


def binary_contents(stream, binaries):
    """Retain all /usr/bin/ provider claims, including unmatched and arch-all providers."""
    paths = defaultdict(Counter)
    counts = Counter({"unmatched_provider_links": 0})
    unparsed = Counter()
    for line in stream:
        counts["rows"] += 1
        if not line.startswith((b"usr/bin/", b"/usr/bin/")):
            continue
        counts["program_rows"] += 1
        columns = line.rstrip(b"\n").rsplit(None, 1)
        if len(columns) != 2:
            unparsed[hashlib.sha256(line).hexdigest()] += 1
            continue
        raw_path, providers = columns
        providers = providers.split(b",")
        if any(not NAME.fullmatch(provider.rsplit(b"/", 1)[-1]) for provider in providers):
            unparsed[hashlib.sha256(line).hexdigest()] += 1
            continue
        path = b"/" + raw_path.removeprefix(b"/")
        if b".." in path.split(b"/") or b"." in path.split(b"/") or b"//" in path or path.endswith(b"/"):
            unparsed[hashlib.sha256(line).hexdigest()] += 1
            continue
        for provider in providers:
            label = provider.decode("ascii")
            name = label.rsplit("/", 1)[-1]
            paths[name][path, label] += 1
            counts["provider_links"] += 1
            if name not in binaries:
                counts["unmatched_provider_links"] += 1
    counts["unparsed_rows"] = sum(unparsed.values())
    return paths, counts, unparsed


def contents_claims(claims):
    return [{"path": show_path(path), "provider": provider, "occurrences": count}
            for (path, provider), count in sorted(claims.items())]


def source_refs(sources):
    result = defaultdict(list)
    for name, variants in sources.items():
        for row, repeats in variants:
            descriptor = row["descriptors"]
            row["entry_id"] = entry_id(name, row["version"], descriptor[0]["sha256"]) if len(descriptor) == 1 else None
            row["row_id"] = hashlib.sha256(encoded(row)).hexdigest()
            row["occurrences"] = repeats
            result[name, row["version"]].append(row)
    return result


def reconcile_binaries(binaries, claims, sources_by_version, tally):
    mapped = defaultdict(list)
    for name, variants in binaries.items():
        for row, repeats in variants:
            row["row_id"] = hashlib.sha256(encoded(row)).hexdigest()
            row["occurrences"] = repeats
            tally["binary_paragraphs"] += repeats
            tally["binary_rows"] += 1
            if row["binary_only_rebuild"]:
                tally["binary_only_rebuilds"] += 1
            tally["binary_architectures"][row["architecture"]] += 1
            source_matches = sources_by_version.get((row["source_name"], row["source_version"]), [])
            row["source_rows"] = sorted(source["row_id"] for source in source_matches)
            if row["architecture"] != "amd64":
                join = "non_amd64"
            elif row["source_name"] is None:
                join = "malformed_source"
            elif len(source_matches) > 1:
                join = "ambiguous_source"
            elif not source_matches:
                join = "missing_source_version"
            elif source_matches[0]["entry_id"] is None:
                join = "unresolved_descriptor"
            else:
                join = "resolved"
                mapped[source_matches[0]["row_id"]].append(row)
            row["source_join"] = join
            tally["binary_source_joins"][join] += 1
            if name not in claims:
                attribution = "no_installed_program_path"
            elif len(variants) != 1:
                attribution = "ambiguous_binary_name"
            elif row["architecture"] != "amd64":
                attribution = "non_amd64"
            else:
                attribution = "amd64_path_claims"
            row["contents_join"] = attribution
            tally["binary_contents_joins"][attribution] += 1
    return mapped


def enumerate_rows(streams, registration, quarantine, signers, output):
    sources = group_records(source_records(lzma.LZMAFile(streams[SOURCES])))
    binaries = group_records(binary_records(lzma.LZMAFile(streams[PACKAGES])))
    by_version = source_refs(sources)
    paths, appearances, source_counts, bad_source, unknown_source = source_contents(
        gzip.GzipFile(fileobj=streams[SOURCE_CONTENTS]), sources,
    )
    claims, binary_counts, bad_binary = binary_contents(
        gzip.GzipFile(fileobj=streams[BINARY_CONTENTS]), binaries,
    )
    tally = {
        "source_names": len(sources), "source_rows": 0, "source_paragraphs": 0,
        "binary_names": len(binaries), "binary_rows": 0, "binary_paragraphs": 0,
        "source_contents": source_counts, "binary_contents": binary_counts,
        "binary_architectures": Counter(), "binary_source_joins": Counter(),
        "binary_contents_joins": Counter(), "screen_candidates": Counter({"C": 0, "C++": 0}),
        "source_exclusion_reasons": Counter(), "source_outcomes": Counter(),
        "excluded_source_rows": 0, "binary_only_rebuilds": 0,
    }
    mapped = reconcile_binaries(binaries, claims, by_version, tally)

    output.write(encoded({
        "type": "inputs", "schema": "call-pair-screen-enumeration-v1",
        "registration": registration, "signers": signers, "policy": POLICY, "quarantine": quarantine,
    }))
    for name in sorted(sources.keys() | appearances.keys()):
        source_paths = sorted(paths.pop(name, ()))
        c_count = sum(path.endswith(C_SUFFIXES) for path in source_paths)
        cpp_count = len(source_paths) - c_count
        output.write(encoded({
            "type": "source_contents", "name": name, "appearances": appearances[name],
            "c": c_count, "cpp": cpp_count, "paths": [show_path(path) for path in source_paths],
        }))
        variants = sources.get(name, ())
        ordered = sorted((row for row, _ in variants), key=lambda row: (
            row["version"], row["descriptors"][0]["sha256"] if row["descriptors"] else "", row["row_id"],
        ))
        for row in ordered:
            reasons = set(row["metadata_problems"])
            links = sorted(mapped[row["row_id"]], key=lambda binary: (
                binary["name"], binary["version"], binary["row_id"],
            ))
            programs = [binary["row_id"] for binary in links if binary["contents_join"] == "amd64_path_claims"]
            if len(by_version[name, row["version"]]) > 1:
                reasons.add("ambiguous_source_identity")
            if len(variants) > 1 and source_paths:
                reasons.add("ambiguous_source_contents_version")
            if not source_paths:
                reasons.add("no_qualifying_source_paths")
            if not links:
                reasons.add("no_resolved_amd64_binary")
            if not programs:
                reasons.add("no_resolved_amd64_program_path")
            if row["compressed_bytes"] > LIMIT:
                reasons.add("compressed_size_over_limit")

            provisional = None
            if source_paths and len(variants) == 1:
                provisional = "C" if c_count > cpp_count else "C++"
            tally["source_rows"] += 1
            tally["source_paragraphs"] += row["occurrences"]
            if reasons:
                tally["excluded_source_rows"] += 1
                tally["source_exclusion_reasons"].update(reasons)
                tally["source_outcomes"][" ".join(sorted(reasons))] += 1
            else:
                tally["source_outcomes"]["screen_candidate"] += 1
                tally["screen_candidates"][provisional] += 1

            exposure = [group["id"] for group in quarantine["groups"]
                        if any(re.fullmatch(pattern, name) for pattern in group.get("source_name_patterns", ()))]
            output.write(encoded({
                "type": "source", **row, "source_contents_name": name,
                "provisional_language": provisional, "screen_candidate": not reasons,
                "reasons": sorted(reasons), "binary_rows": [binary["row_id"] for binary in links],
                "program_binary_rows": programs,
                "quarantine_exposure": "name_indication" if exposure else "unresolved",
                "quarantine_name_matches": exposure, "component_disposition": None,
            }))

    for name in sorted(binaries.keys() | claims.keys()):
        output.write(encoded({
            "type": "binary_contents", "name": name,
            "claims": contents_claims(claims.get(name, {})),
            "status": "name_in_packages" if name in binaries else "missing_binary_name",
        }))
        for row, _ in sorted(binaries.get(name, ()), key=lambda item: (
            item[0]["architecture"], item[0]["version"], item[0]["row_id"],
        )):
            output.write(encoded({"type": "binary", **row}))

    output.write(encoded({
        "type": "counts", **tally, "unparsed_source_contents": bad_source,
        "unparsed_binary_program_contents": bad_binary, "unknown_source_contents_names": unknown_source,
    }))
    return tally
