"""Acquire the fixed inputs and authenticate their exact bytes for offline replay."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


PROFILE_ROOT = (
    Path(__file__).resolve().parents[3] / "benchmarks/call-pairs/development/screen"
)
SOURCES = "main/source/Sources.xz"
PACKAGES = "main/binary-amd64/Packages.xz"
SOURCE_CONTENTS = "main/Contents-source.gz"
BINARY_CONTENTS = "main/Contents-amd64.gz"
HEX = re.compile(r"[0-9a-fA-F]{64}")


def profile():
    return json.loads((PROFILE_ROOT / "trixie-13.8.json").read_bytes())


def validate_bytes(stream, pin, label):
    if stream.seek(0, 2) != pin["bytes"]:
        raise ValueError(f"{label}: byte count differs from registration")
    stream.seek(0)
    if hashlib.file_digest(stream, "sha256").hexdigest() != pin["sha256"]:
        raise ValueError(f"{label}: SHA-256 differs from registration")
    stream.seek(0)


def release_checks(text, registration):
    headers = {}
    signed = {}
    field = None
    for line in text.splitlines():
        if line.startswith(" "):
            if field == "SHA256":
                digest, size, path = line.split()
                if path in signed or not HEX.fullmatch(digest) or not size.isascii() or not size.isdecimal():
                    raise ValueError(f"invalid or duplicate signed SHA256 entry: {path}")
                signed[path] = (int(size), digest.lower())
        else:
            field, separator, value = line.partition(":")
            if not separator or field in headers:
                raise ValueError(f"invalid or duplicate Release field: {field}")
            headers[field] = value.strip()

    for field, value in registration["release_fields"].items():
        if headers.get(field) != value:
            raise ValueError(f"unexpected signed Release {field}")
    if ("amd64" not in headers.get("Architectures", "").split()
            or "main" not in headers.get("Components", "").split()):
        raise ValueError("signed Release does not cover main amd64")
    for path, pin in registration["indexes"].items():
        if signed.get(path) != (pin["bytes"], pin["sha256"]):
            raise ValueError(f"{path}: signed SHA256 entry differs from registration")


def authenticate_release(root, registration, scratch):
    """Return fingerprint pairs after GnuPG verifies the registered cleartext."""
    with (root / "InRelease").open("rb") as stream:
        validate_bytes(stream, registration["inrelease"], "InRelease")
        inrelease = stream.read()

    with tempfile.TemporaryDirectory(prefix="release-", dir=scratch) as directory:
        home = Path(directory)
        keyring = home / "trusted.gpg"
        with keyring.open("wb") as output:
            for filename, pin in sorted(registration["keys"].items()):
                with (root / "keys" / filename).open("rb") as stream:
                    validate_bytes(stream, pin, filename)
                    packet = subprocess.run(
                        ["gpg", "--no-options", "--homedir", str(home), "--batch", "--dearmor"],
                        input=stream.read(), capture_output=True, check=True, timeout=20,
                    ).stdout
                    output.write(packet)

        status = subprocess.run(
            ["gpgv", "--homedir", str(home), "--keyring", str(keyring), "--status-fd", "1",
             "--output", str(home / "Release"), "-"],
            input=inrelease, capture_output=True, check=True, timeout=20,
        ).stdout.decode("utf-8", errors="replace")

        expected = sorted((key["primary"], key["signing"]) for key in registration["keys"].values())
        found = sorted((parts[-1], parts[2]) for line in status.splitlines()
                       if (parts := line.split())[:2] == ["[GNUPG:]", "VALIDSIG"])
        if found != expected:
            raise ValueError("InRelease signer fingerprint pairs differ from registration")
        release_checks((home / "Release").read_text(encoding="utf-8"), registration)
    return found


def fetch(destination, pin, urls):
    if destination.resolve() != destination:
        raise ValueError(f"indirect acquisition path: {destination.name}")
    if destination.exists():
        with destination.open("rb") as stream:
            validate_bytes(stream, pin, destination.name)
        print(f"verified retained {destination.name}", flush=True)
        return

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent) as download:
        for url in urls:
            print(f"GET {url}", flush=True)
            try:
                result = subprocess.run(
                    ["curl", "-q", "--proto", "=https", "--proto-redir", "=https",
                     "--location", "--fail", "--silent", "--show-error",
                     "--retry", "1", "--connect-timeout", "10", "--max-time", "120",
                     "--max-filesize", str(pin["bytes"]), "--output", download.name,
                     "--write-out", "%{http_code} %{size_download} %{url_effective}\n", url],
                    timeout=260,
                )
            except subprocess.TimeoutExpired:
                print(f"timed out acquiring {destination.name}", flush=True)
                continue
            if result.returncode:
                continue
            try:
                validate_bytes(download, pin, destination.name)
            except ValueError as error:
                print(error, flush=True)
                continue
            destination.hardlink_to(download.name)
            return
    raise ValueError(f"{destination.name}: registered bytes unavailable")


def acquire(root, registration, scratch):
    snapshot = registration["snapshot"]
    for filename, pin in sorted(registration["keys"].items()):
        fetch(root / "keys" / filename, pin, [f"https://ftp-master.debian.org/keys/{filename}"])

    pin = registration["inrelease"]
    fetch(root / "InRelease", pin, [
        f"{snapshot}/InRelease",
        f"https://snapshot.debian.org/file/{pin['snapshot_file']}/InRelease",
    ])
    print(f"verified InRelease signers {authenticate_release(root, registration, scratch)}", flush=True)

    for path, pin in sorted(registration["indexes"].items()):
        parent = path.rsplit("/", 1)[0]
        fetch(root / path, pin, [
            f"{snapshot}/{path}",
            f"https://snapshot.debian.org/file/{pin['snapshot_file']}/{pin['sha256']}",
            f"https://deb.debian.org/debian/dists/trixie/{parent}/by-hash/SHA256/{pin['sha256']}",
        ])
