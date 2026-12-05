#!/usr/bin/env python3
"""Rebuild the application JAR from an unchanged tree and require byte-identical output.

The web server's applicationBuildId is the SHA-256 of this JAR, so a release checksum is only
reproducible from source when two Gradle invocations produce the same bytes (#1789). The second
invocation reruns the generated-resource producers (the native helpers are never up to date),
resource processing and the JAR task itself. Every entry is also scanned for the repository's
absolute path and for the producers' private build-directory names. Shipped helper JSON records
are additionally closed over path text: a string that contains "/" anywhere must be either an
exact fixed platform recipe constant in its own field or a whole `${BUILD_ROOT}/<name>` logical
location, and no string may contain a backslash, a percent-encoded separator or a drive
designator such as `C:`. Member names are held to the same rule as values, and a repeated
member name is refused. That refuses compiler locations outside the checkout
(for example a user-local toolchain) and POSIX, drive-letter or UNC paths that are quoted or
embedded in other text such as a compiler banner.
"""

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST_MARKERS = (".analysis-io-build-", ".native-helper-build-")
BUILD_RECORDS = (
    "analysis-native-io/build-v1.json",
    "oracle/native-helper/decomp-llvm-behavior-helper-build-v2.json",
    "oracle/native-helper/llvm-behavior-native-helper-deployment-reference-v1.json",
)
PLATFORM_PATHS = {
    ("compilation", "workingDirectory"): "/",
    ("compilation", "environment", "PATH"): "/usr/bin:/bin",
}
# The only slash-bearing spelling a producer writes besides the constants above. Each component
# is a plain name, so `..`, a second root, or surrounding text cannot ride along with the token.
# Spellings without a forward slash: any backslash, a percent-encoded separator, or a drive
# designator. A drive designator is one ASCII letter and a colon directly followed by more of the
# same token (`C:\\x`, `D:sdk`). The letter must start a word or be attached to an option such as
# `-I` or `-isystem` (`-ID:sdk`), so `/usr/bin:/bin` and `4:14.2` do not count. A colon followed by
# whitespace or the end of the text is an ordinary label (`v: 1.0`); a label written without a
# space (`v:1.0`) cannot be told from a drive-relative path and is refused, as the producers
# neutralize it. This must stay the same rule as the producers' and verifiers' Kotlin pattern.
FOREIGN_PATH_TEXT = re.compile(
    r"\\|%2[fF]|%5[cC]|(?<![A-Za-z0-9])(?:-{1,2}[A-Za-z]*)?[A-Za-z]:(?=\S)", re.ASCII)
BUILD_ROOT_LOCATION = re.compile(r"\$\{BUILD_ROOT\}(?:/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)+")


class DuplicateMemberName(ValueError):
    """A repeated name would hide every earlier value, and its member names, from the scan."""


def closed_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise DuplicateMemberName()
    return document


def build_record_path_failures(archive: dict[str, bytes]) -> list[str]:
    failures = []

    def visit(value, path: tuple[str, ...]) -> None:
        if isinstance(value, dict):
            for index, (key, child) in enumerate(value.items()):
                if "/" in key or FOREIGN_PATH_TEXT.search(key):
                    # The name is itself the leak, so report its position rather than repeat it.
                    failures.append("build-host path text in " + name + ": member name " + str(index) +
                                    " of " + (".".join(path) or "the document"))
                    continue
                visit(child, (*path, key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, (*path, str(index)))
        elif isinstance(value, str) and ("/" in value or FOREIGN_PATH_TEXT.search(value)):
            if PLATFORM_PATHS.get(path) != value and not BUILD_ROOT_LOCATION.fullmatch(value):
                failures.append("build-host path text in " + name + ": " + ".".join(path))

    for name in BUILD_RECORDS:
        if name not in archive:
            failures.append("missing shipped build record: " + name)
            continue
        try:
            visit(json.loads(archive[name], object_pairs_hook=closed_object), ())
        except (ValueError, UnicodeError) as error:
            failures.append(f"invalid shipped build record {name}: {type(error).__name__}")
    return failures


def application_jar() -> pathlib.Path:
    jars = sorted((ROOT / "build/libs").glob("llm-bin-patch-*.jar"))
    if len(jars) != 1:
        sys.exit(f"expected exactly one application JAR in build/libs, found {[jar.name for jar in jars]}")
    return jars[0]


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def gradle(arguments: list[str], tasks: list[str]) -> None:
    subprocess.run([str(ROOT / "gradlew"), "--no-daemon", *arguments, *tasks], cwd=ROOT, check=True)


def entries(path: pathlib.Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gradle-arg", action="append", default=[], help="extra Gradle argument, e.g. --offline")
    options = parser.parse_args()

    gradle(options.gradle_arg, ["jar"])
    jar = application_jar()
    evidence = ROOT / "build/reproducible-jar"
    shutil.rmtree(evidence, ignore_errors=True)
    evidence.mkdir(parents=True)
    first = evidence / "first.jar"
    shutil.copyfile(jar, first)

    gradle(options.gradle_arg, ["processResources", "--rerun", "jar", "--rerun"])
    second = application_jar()
    first_sha, second_sha = sha256(first), sha256(second)
    print(f"first  {first_sha}  {jar.name}")
    print(f"second {second_sha}  {second.name}")

    failures = []
    if first_sha != second_sha:
        before, after = entries(first), entries(second)
        changed = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
        failures.append("application JAR differs between invocations; changed entries: " +
                        (", ".join(changed) if changed else "(metadata only: timestamps or order)"))
    root = str(ROOT).encode()
    # Producer classes legitimately hold the temporary-directory prefixes as string constants.
    shipped = entries(second)
    failures.extend(build_record_path_failures(shipped))
    leaking = sorted(name for name, data in shipped.items() if root in data or (
        not name.endswith(".class") and any(marker.encode() in data for marker in HOST_MARKERS)))
    if leaking:
        failures.append("application JAR embeds build-host paths in: " + ", ".join(leaking))
    for failure in failures:
        print(failure, file=sys.stderr)
    if not failures:
        print("application JAR is byte-identical across Gradle invocations and carries no build-tree paths")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
