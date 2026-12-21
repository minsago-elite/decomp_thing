"""Read the one authorized link input from the already verified package."""

from io import BytesIO
import re
import subprocess
import tarfile

from oracle.call_pairs.toolchain.metadata import package_file

from .canonical import EvidenceError, digest, require

GUEST_PATH = "/usr/lib/x86_64-linux-gnu/libc_nonshared.a"
MEMBER_PATH = GUEST_PATH.removeprefix("/")
MEMBER_SHA256 = "22a836e3aff767b559a703d42bde40fdb0e550297dbd99dd565f6a68b3ae8dda"
MEMBER_SIZE = 5098
PACKAGE = {
    "name": "libc6-dev",
    "version": "2.41-12+deb13u5",
    "architecture": "amd64",
    "path": "pool/main/g/glibc/libc6-dev_2.41-12+deb13u5_amd64.deb",
    "sha256": "858f4d477cc39324f3c6582cdebcf38928fb385bb17b40518c77a7dccd296428",
    "size": 1991168,
}


class MissingMember(EvidenceError):
    pass


def read_member(data):
    with tarfile.open(fileobj=BytesIO(data), mode="r:*") as archive:
        members = [row for row in archive if row.name.removeprefix("./") == MEMBER_PATH]
        if not members:
            raise MissingMember("supplemental package member missing")
        require(len(members) == 1 and members[0].type == tarfile.REGTYPE
                and members[0].size == MEMBER_SIZE, "supplemental package member differs")
        with archive.extractfile(members[0]) as stream:
            result = stream.read()
    require(len(result) == MEMBER_SIZE and digest(result) == MEMBER_SHA256,
            "supplemental package member identity differs")
    return result


def package_member(root, verified):
    rows = [row for row in verified["packages"] if row["name"] == PACKAGE["name"]]
    if not rows:
        raise MissingMember("supplemental package missing")
    require(len(rows) == 1 and all(rows[0].get(key) == value for key, value in PACKAGE.items()),
            "unexpected supplemental package")
    path = package_file(root, rows[0])
    relative = "signed/packages/" + path.name
    listing = subprocess.check_output(["bsdtar", "-tf", str(path)], timeout=20)
    members = [name.decode("ascii") for name in listing.splitlines()
               if re.fullmatch(rb"data\.tar(?:\.(?:gz|xz|bz2))?", name)]
    require(len(members) == 1, "unexpected package data archive")
    data = subprocess.check_output(["bsdtar", "-xOf", str(path), members[0]], timeout=20)
    return relative, read_member(data)


def check_member(root, verified):
    try:
        return package_member(root, verified), None
    except (FileNotFoundError, MissingMember):
        return None, "missing-input"
    except (ValueError, tarfile.TarError):
        return None, "artifact-mismatch"
    except (OSError, subprocess.SubprocessError):
        return None, "dependency-unavailable"
