"""Independently recompute candidate identifiers and languages from verified indexes."""

from __future__ import annotations

from collections import Counter, defaultdict
import gzip
import hashlib
import json
import lzma
import re

from .inputs import BINARY_CONTENTS, PACKAGES, SOURCE_CONTENTS, SOURCES


_CONTROL_FIELD = re.compile(rb"^([A-Za-z0-9-]+):[ \t]*(.*(?:\n[ \t]+[^\n]*)*)", re.M)


def records(data):
    record = []
    for line in data:
        if line == b"\n":
            if record:
                yield dict(_CONTROL_FIELD.findall(b"".join(record)))
                record.clear()
        else:
            record.append(line)
    if record:
        yield dict(_CONTROL_FIELD.findall(b"".join(record)))


def candidates(streams):
    plausible = {}
    source_name_tally = Counter()
    seen = set()
    for source in records(lzma.open(streams[SOURCES])):
        name, version = source[b"Package"], source[b"Version"]
        files = {(filename, digest.lower(), int(size))
                 for digest, size, filename in (line.split() for line in
                     source.get(b"Checksums-Sha256", b"").splitlines() if line.strip())}
        outline = name, version, source[b"Directory"], frozenset(files)
        if outline in seen:
            continue
        seen.add(outline)
        source_name_tally[name] += 1
        descriptors = {digest for filename, digest, _ in files if filename.endswith(b".dsc")}
        archive_pattern = rb"\.(?:gz|xz|bz2|lzma|zst)$"
        archives = {(digest, size) for filename, digest, size in files if re.search(archive_pattern, filename)}
        if (
            len(descriptors) == 1 and archives and sum(size for _, size in archives) <= 8388608
            and len({filename for filename, _, _ in files}) == len(files)
            and len({digest for _, digest, _ in files}) == len({(digest, size) for _, digest, size in files})
            and all(filename.endswith((b".dsc", b".asc")) or re.search(archive_pattern, filename)
                    for filename, _, _ in files)
        ):
            plausible[name] = version, next(iter(descriptors))

    plausible = {name: descriptor for name, descriptor in plausible.items() if source_name_tally[name] == 1}

    installed = set()
    provider_pattern = re.compile(rb"(?:(?:[\w+.-]+/)*)([a-z0-9][a-z0-9+.\-]*)$")
    for line in gzip.GzipFile(fileobj=streams[BINARY_CONTENTS]):
        match = re.match(rb"^/?usr/bin/(.+?)[ \t]+([^\s]+)\n?$", line)
        if match and not re.search(rb"(?:^|/)(?:\.{1,2}|)(?:/|$)", match[1]):
            providers = [provider_pattern.fullmatch(label) for label in match[2].split(b",")]
            if all(providers):
                installed.update(provider[1] for provider in providers)

    mapped = defaultdict(set)
    for package in records(lzma.open(streams[PACKAGES])):
        name = package[b"Package"]
        if name not in installed:
            continue
        mapped[name].add(tuple(package.get(field) for field in (
            b"Architecture", b"Version", b"Source", b"Section", b"Filename", b"SHA256", b"Size",
        )))

    program_sources = set()
    for name, variants in mapped.items():
        if len(variants) != 1:
            continue
        architecture, version, declaration, *_ = next(iter(variants))
        if architecture != b"amd64":
            continue
        if declaration is not None:
            match = re.fullmatch(rb"([a-z0-9][a-z0-9+.-]*)(?: \(([^\s()]+)\))?", declaration)
            if match is None:
                continue
            name, explicit = match.groups()
            version = explicit or version
        if name in plausible and version == plausible[name][0]:
            program_sources.add(name)

    c_units, cpp_units = defaultdict(set), defaultdict(set)
    path_pattern = re.compile(rb"(?!debian/)(.+\.([cC]|cc|cpp|cxx))\t([a-z0-9][a-z0-9+.\-]*(?:,[a-z0-9][a-z0-9+.\-]*)*)\n?$")
    for line in gzip.GzipFile(fileobj=streams[SOURCE_CONTENTS]):
        match = path_pattern.fullmatch(line)
        if match:
            units = c_units if match[2] == b"c" else cpp_units
            for name in match[3].split(b","):
                if name in program_sources:
                    units[name].add(match[1])

    result = {}
    for name in program_sources:
        c, cpp = len(c_units[name]), len(cpp_units[name])
        if c + cpp:
            fields = (name, *plausible[name])
            identifier = b"".join(len(value).to_bytes(8, "big") + value for value in fields).hex()
            result[identifier] = "C" if c > cpp else "C++"
    return result


def compare(streams, ledger):
    expected = candidates(streams)
    observed = {}
    declared_counts = None
    for line in ledger:
        row = json.loads(line)
        if row["type"] == "source" and row["screen_candidate"]:
            if row["entry_id"] in observed:
                raise ValueError("duplicate candidate ID in ledger")
            # Independently bind the framed ID back to the row fields.
            parts = [value.encode("utf-8") for value in (
                row["name"], row["version"], row["descriptors"][0]["sha256"],
            )]
            framed = b"".join(len(part).to_bytes(8, "big") + part for part in parts).hex()
            if framed != row["entry_id"]:
                raise ValueError("candidate ID differs from ledger row identity")
            observed[framed] = row["provisional_language"]
        if row["type"] == "counts":
            declared_counts = row["screen_candidates"]

    if observed != expected:
        missing = expected.keys() - observed.keys()
        added = observed.keys() - expected.keys()
        changed = sum(expected[key] != observed[key] for key in expected.keys() & observed.keys())
        raise ValueError(f"candidate membership differs: {len(missing)} missing, {len(added)} added, {changed} changed language")
    counts = Counter({"C": 0, "C++": 0})
    counts.update(expected.values())
    if counts != declared_counts:
        raise ValueError("candidate counts in ledger differ")
    membership = hashlib.sha256()
    for identifier in sorted(expected):
        membership.update(bytes.fromhex(identifier) + b"\t" + expected[identifier].encode("ascii") + b"\n")
    return {"candidate_counts": counts, "candidate_membership_sha256": membership.hexdigest()}
