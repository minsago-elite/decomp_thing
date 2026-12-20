"""Authenticate the registered Debian metadata and resolve its bounded package closure."""

import hashlib
import json
import lzma
import operator
import re
import subprocess
import tempfile
from collections import Counter
from itertools import zip_longest
from pathlib import Path


class VerificationError(Exception):
    """An input or observation did not meet its commitment."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def identity(path):
    with path.open("rb") as stream:
        size = path.stat().st_size
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"size": size, "sha256": digest}


def check_file(path, commitment):
    expected = {field: commitment[field] for field in ("size", "sha256")}
    require(path.is_file() and not path.is_symlink(), f"missing or nonregular input: {path}")
    require(identity(path) == expected, f"size or SHA-256 mismatch: {path}")


def encode(value):
    return json.dumps(value, sort_keys=True, indent=2) + "\n"


def deb822(lines):
    """Read release and Packages records, retaining folded field content."""
    record = {}
    for raw in lines:
        line = raw.rstrip("\n")
        if not line:
            if record:
                yield record
                record = {}
        elif line.startswith((" ", "\t")):
            require(bool(record), "unexpected Debian metadata continuation")
            record[field] += "\n" + line
        else:
            field, separator, value = line.partition(":")
            require(separator and field not in record, f"invalid Debian field: {field!r}")
            record[field] = value.lstrip()
    if record:
        yield record


def signer_pairs(status):
    pairs = []
    bad = {"BADSIG", "ERRSIG", "NO_PUBKEY", "EXPSIG", "EXPKEYSIG", "REVKEYSIG",
           "KEYREVOKED", "KEYEXPIRED", "SIGEXPIRED", "FAILURE", "ERROR"}
    for line in status.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != "[GNUPG:]":
            continue
        require(fields[1] not in bad, f"GnuPG reported {fields[1]}")
        if fields[1] == "VALIDSIG":
            require(len(fields) == 12 and fields[9:11] == ["8", "01"],
                    "unexpected GnuPG signature record")
            pairs.append((fields[2], fields[11]))
    return Counter(pairs)


def authenticate(inputs, pin, scratch):
    """Verify using only the pinned key bytes and the machine-readable gpgv status."""
    release = inputs / "InRelease"
    check_file(release, pin["release"])
    expected = Counter((key["signer"], key["primary"]) for key in pin["keys"])
    with tempfile.TemporaryDirectory(dir=scratch, prefix="gpg-") as work:
        home = Path(work)
        keyrings = []
        for key in pin["keys"]:
            armored = inputs / key["name"]
            check_file(armored, key)
            keyring = home / (armored.stem + ".gpg")
            subprocess.run(
                ["gpg", "--no-options", "--batch", "--no-autostart", "--homedir", work, "--dearmor",
                 "--output", str(keyring), str(armored)],
                check=True, timeout=20,
            )
            keyrings.extend(("--keyring", str(keyring)))
        plaintext = home / "Release"
        result = subprocess.run(
            ["gpgv", "--homedir", work, *keyrings, "--status-fd", "1",
             "--output", str(plaintext), str(release)],
            text=True, capture_output=True, timeout=20,
        )
        print(result.stderr, end="", flush=True)
        print(result.stdout, end="", flush=True)
        require(result.returncode == 0, "gpgv failed to authenticate InRelease")
        require(signer_pairs(result.stdout) == expected, "InRelease signer set differs from pin")
        records = list(deb822(plaintext.read_text().splitlines(keepends=True)))
    require(len(records) == 1, "expected one release record")
    release_fields = records[0]
    for field, value in pin["release_fields"].items():
        require(release_fields.get(field) == value, f"wrong release {field}")
    require("amd64" in release_fields["Architectures"].split()
            and "main" in release_fields["Components"].split(), "wrong release architecture or component")

    index = pin["index"]
    matches = [line.split() for line in release_fields["SHA256"].splitlines()
               if line.split()[-1:] == [index["path"]]]
    require(matches == [[index["sha256"], str(index["size"]), index["path"]]],
            "signed binary-index commitment differs from registration")
    index_path = inputs / "Packages.xz"
    check_file(index_path, index)
    return index_path


def package_row(record, origin):
    name = record["Package"]
    relation = re.fullmatch(r"([a-z0-9+.-]+)(?: \(([^()]+)\))?",
                            record.get("Source", name))
    require(relation, f"invalid Source for {name}")
    source_name, source_version = relation.groups()
    path = record["Filename"]
    require(re.fullmatch(r"pool/main/(?:[A-Za-z0-9+._~-]+/)+[A-Za-z0-9+._~-]+\.deb", path)
            and not {"..", "."}.intersection(path.split("/")), f"invalid package path: {path}")
    digest = record["SHA256"]
    size = int(record["Size"])
    require(size > 0 and re.fullmatch(r"[0-9a-f]{64}", digest), f"invalid identity for {name}")
    return {
        "name": name, "architecture": record["Architecture"], "version": record["Version"],
        "source": {"name": source_name, "version": source_version or record["Version"]},
        "origin": origin, "path": path, "size": size, "sha256": digest,
        "depends": record.get("Depends", ""), "pre_depends": record.get("Pre-Depends", ""),
    }


def version_parts(version):
    epoch, colon, rest = version.partition(":")
    if not colon:
        epoch, rest = "0", epoch
    upstream, hyphen, revision = rest.rpartition("-")
    if not hyphen:
        upstream, revision = revision, "0"
    require(epoch.isascii() and epoch.isdecimal()
            and re.fullmatch(r"[0-9][A-Za-z0-9.+:~\-]*", upstream)
            and re.fullmatch(r"[A-Za-z0-9.+~]+", revision), f"invalid Debian version: {version}")
    return int(epoch), upstream, revision


def compare_part(left, right):
    # Debian Policy 5.6.12: alternate nondigit lexical order and numeric order.
    def order(char):
        if char == "~":
            return -1
        if not char:
            return 0
        return ord(char) + (0 if char.isalpha() else 256)

    while left or right:
        left_text = re.match(r"[^0-9]*", left)[0]
        right_text = re.match(r"[^0-9]*", right)[0]
        for a, b in zip_longest(left_text, right_text, fillvalue=""):
            if a != b:
                return order(a) - order(b)
        left = left[len(left_text):]
        right = right[len(right_text):]
        left_digits = re.match(r"[0-9]*", left)[0]
        right_digits = re.match(r"[0-9]*", right)[0]
        difference = int(left_digits or "0") - int(right_digits or "0")
        if difference:
            return difference
        left = left[len(left_digits):]
        right = right[len(right_digits):]
    return 0


def compare_versions(left, right):
    left_epoch, left_upstream, left_revision = version_parts(left)
    right_epoch, right_upstream, right_revision = version_parts(right)
    return (left_epoch - right_epoch or compare_part(left_upstream, right_upstream)
            or compare_part(left_revision, right_revision))


_RELATION = re.compile(r"([a-z0-9+.-]+)(?: \((<<|<=|=|>=|>>) ([^() ]+)\))?")
_COMPARE = {"<<": operator.lt, "<=": operator.le, "=": operator.eq,
            ">=": operator.ge, ">>": operator.gt}


def dependency_choices(row):
    """This registered closure contains only unqualified, concrete dependencies."""
    for field in ("pre_depends", "depends"):
        for clause in row[field].split(",") if row[field] else ():
            match = _RELATION.fullmatch(clause.strip())
            require(match, f"unsupported dependency choice for {row['name']}: {clause.strip()}")
            yield match.groups()


def resolve(index_path, pin):
    """Regenerate the exact closure from the authenticated index, with no APT state."""
    fields = ("Package", "Architecture", "Version", "Source", "Filename", "Size",
              "SHA256", "Depends", "Pre-Depends")
    with lzma.open(index_path, "rt", encoding="utf-8") as stream:
        records = {}
        for record in deb822(stream):
            name = record["Package"]
            if record["Architecture"] in ("amd64", "all"):
                records.setdefault(name, []).append({field: record[field] for field in fields
                                                     if field in record})

    selected = {}
    pending = [(name, "=", version) for name, version in pin["roots"].items()]
    while pending:
        name, relation, version = pending.pop()
        if name not in selected:
            matches = records.get(name, ())
            if name in pin["revision_choices"]:
                choice = pin["revision_choices"][name]
                matches = [record for record in matches if record["Version"] == choice]
            require(len(matches) == 1, f"missing or ambiguous amd64/all package: {name}")
            row = package_row(matches[0], pin["origin"])
            require(name not in pin["roots"] or row["architecture"] == "amd64",
                    f"wrong architecture for toolchain root: {name}")
            selected[name] = row
            pending.extend(dependency_choices(row))
        if relation:
            actual = selected[name]["version"]
            require(_COMPARE[relation](compare_versions(actual, version), 0),
                    f"{name} {actual} does not satisfy {relation} {version}")
    require(pin["revision_choices"].keys() <= selected.keys(), "unused package revision choice")
    return {"schema": 1, "packages": [selected[name] for name in sorted(selected)]}


def check_lock(resolved, locked):
    require(resolved == locked, "package lock differs from authenticated identities or dependencies")


def package_file(inputs, row):
    return inputs / "packages" / f"{row['sha256']}.deb"


def check_packages(inputs, lock):
    for row in lock["packages"]:
        check_file(package_file(inputs, row), row)
        print(f"package {row['name']} {row['version']} {row['architecture']} "
              f"{row['size']} {row['sha256']}", flush=True)
