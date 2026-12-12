#!/usr/bin/env python3
"""Restore a verified repository artifact from a successful default-branch CI run."""

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
DESTINATION = BUILD / "gradle-verified-repository"
API = "https://api.github.com"
MAX_METADATA = 2 * 1024 * 1024
ARTIFACTS_PER_PAGE = 40
MAX_ARTIFACT_PAGES = 5
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_FILES = 4096
MAX_EXPANDED = 512 * 1024 * 1024
CHUNK = 1024 * 1024


class Refused(ValueError):
    """An unexpected or untrusted repository artifact."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(opener, path, token):
    return opener.open(urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }), timeout=30)


def metadata(opener, path, token):
    with request(opener, path, token) as response:
        body = response.read(MAX_METADATA + 1)
    if len(body) > MAX_METADATA:
        raise Refused("Actions metadata exceeds the byte limit")
    result = json.loads(body)
    if not isinstance(result, dict):
        raise Refused("Actions metadata must be an object")
    return result


def positive_id(value):
    return type(value) is int and value > 0


def select(artifacts, repository_id, default_branch, workflow_id, name, get_run):
    """Use repository artifact metadata to filter, then authenticate the producer run."""
    for artifact in artifacts:
        run = artifact.get("workflow_run") or {}
        run_id = run.get("id")
        if (artifact.get("name") != name or artifact.get("expired") is not False
                or run.get("repository_id") != repository_id or run.get("head_repository_id") != repository_id
                or run.get("head_branch") != default_branch or not positive_id(run_id)):
            continue
        producer = get_run(run_id)
        source = producer.get("head_sha")
        if (producer.get("id") != run_id or producer.get("workflow_id") != workflow_id
                or producer.get("event") != "push" or producer.get("head_branch") != default_branch
                or producer.get("status") != "completed" or producer.get("conclusion") != "success"
                or (producer.get("repository") or {}).get("id") != repository_id
                or (producer.get("head_repository") or {}).get("id") != repository_id
                or not isinstance(source, str) or not re.fullmatch(r"[0-9a-f]{40}", source)
                or source != run.get("head_sha")):
            continue
        artifact_id, size, digest = (artifact.get(field) for field in ("id", "size_in_bytes", "digest"))
        if not positive_id(artifact_id) or not positive_id(size) or size > MAX_ARCHIVE:
            raise Refused("the default-branch artifact has invalid identity or size")
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise Refused("the default-branch artifact lacks a SHA-256 digest")
        return artifact_id, run_id, source, size, digest.removeprefix("sha256:")
    return None


def find_artifact(scope, repository_id, default_branch, workflow_id, name, get_metadata):
    """Inspect bounded pages in order and report a cold miss only at the end of the listing."""
    runs = {}

    def get_run(run_id):
        if run_id not in runs:
            runs[run_id] = get_metadata(f"{scope}/actions/runs/{run_id}")
        return runs[run_id]

    for page in range(1, MAX_ARTIFACT_PAGES + 1):
        query = urllib.parse.urlencode({"name": name, "per_page": ARTIFACTS_PER_PAGE, "page": page})
        listing = get_metadata(f"{scope}/actions/artifacts?{query}")
        count, candidates = listing["total_count"], listing["artifacts"]
        if type(count) is not int or count < 0 or not isinstance(candidates, list) or len(candidates) > ARTIFACTS_PER_PAGE:
            raise Refused("Actions artifact listing is outside its expected bounds")
        choice = select(candidates, repository_id, default_branch, workflow_id, name, get_run)
        if choice is not None:
            return choice
        if page * ARTIFACTS_PER_PAGE >= count:
            return None
    raise Refused("Actions artifact search reached its page limit before the listing ended")


def download(opener, path, token, archive, size, expected_digest):
    # GitHub's short-lived storage URL authenticates the download separately.
    # The bearer token must stay on the API origin.
    try:
        with request(opener, path, token):
            raise Refused("artifact API did not return a download redirect")
    except urllib.error.HTTPError as failure:
        with failure:
            if failure.code != 302:
                raise Refused(f"artifact download API returned HTTP {failure.code}") from None
            location = failure.headers.get("Location", "")
    target = urllib.parse.urlsplit(location)
    if target.scheme != "https" or not target.hostname or target.username or target.password:
        raise Refused("artifact download redirect must use HTTPS")
    digest = hashlib.sha256()
    deadline = time.monotonic() + 180
    total = 0
    with opener.open(location, timeout=30) as body, archive.open("xb") as destination:
        while chunk := body.read(CHUNK):
            total += len(chunk)
            if total > size or time.monotonic() >= deadline:
                raise Refused("repository artifact exceeded the reported size or time limit")
            digest.update(chunk)
            destination.write(chunk)
    if total != size or digest.hexdigest() != expected_digest:
        raise Refused("repository artifact bytes differ from GitHub's digest")


def extract(archive, directory):
    with zipfile.ZipFile(archive) as payload:
        entries = payload.infolist()
        if not 0 < len(entries) <= MAX_FILES or sum(entry.file_size for entry in entries) > MAX_EXPANDED:
            raise Refused("repository zip exceeds the expansion limit")
        seen = set()
        for entry in entries:
            parts = entry.filename.removesuffix("/").split("/")
            kind = stat.S_IFMT(entry.external_attr >> 16)
            regular = stat.S_IFDIR if entry.is_dir() else stat.S_IFREG
            if (entry.orig_filename != entry.filename or any(part in ("", ".", "..") for part in parts)
                    or any(character in entry.filename for character in "\\:\x00")
                    or kind not in (0, regular) or entry.flag_bits & 1 or tuple(parts) in seen):
                raise Refused("repository zip has a linked, duplicate, encrypted or escaping entry")
            seen.add(tuple(parts))
            target = directory.joinpath(*parts)
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with payload.open(entry) as source, target.open("xb") as destination:
                    shutil.copyfileobj(source, destination, CHUNK)


def restore(key, repository, token):
    if not re.fullmatch(r"[0-9a-f]{64}", key) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise Refused("invalid verification key or repository identity")
    if BUILD.is_symlink() or os.path.lexists(DESTINATION):
        raise Refused("repository restore requires a fresh workspace path")
    scope = f"/repos/{repository}"
    opener = urllib.request.build_opener(NoRedirect())
    repo = metadata(opener, scope, token)
    repository_id, default_branch = repo.get("id"), repo.get("default_branch")
    workflow = metadata(opener, f"{scope}/actions/workflows/ci.yml", token)
    workflow_id = workflow.get("id")
    if (repo.get("full_name", "").lower() != repository.lower() or not positive_id(repository_id)
            or not isinstance(default_branch, str) or not default_branch
            or workflow.get("path") != ".github/workflows/ci.yml" or not positive_id(workflow_id)):
        raise Refused("default-branch CI identity could not be established")
    name = f"gradle-verified-default-v2-{key}"
    choice = find_artifact(scope, repository_id, default_branch, workflow_id, name,
                           lambda path: metadata(opener, path, token))
    if choice is None:
        return {"restored": False, "inputKey": key}

    artifact_id, run_id, source, size, digest = choice
    BUILD.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="gradle-restore-", dir=BUILD) as staging:
        archive = Path(staging, "repository.zip")
        directory = Path(staging, "repository")
        directory.mkdir()
        download(opener, f"{scope}/actions/artifacts/{artifact_id}/zip", token, archive, size, digest)
        extract(archive, directory)
        subprocess.run([sys.executable, "-I", "-B", str(ROOT / "scripts/gradle-verification-metadata.py"),
                        "validate-repository", str(ROOT / "gradle/verification-metadata.xml"),
                        str(ROOT / "gradle/verification-signatures.tsv"), str(directory)], check=True,
                       env={key: value for key, value in os.environ.items() if key != "GH_TOKEN"})
        directory.rename(DESTINATION)
    return {"restored": True, "inputKey": key, "artifactId": artifact_id,
            "producerRunId": run_id, "producerSha": source, "archiveSha256": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key")
    args = parser.parse_args()
    try:
        receipt = restore(args.key, os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
        BUILD.mkdir(exist_ok=True)
        with (BUILD / "gradle-repository-restore.json").open("x", encoding="utf-8") as evidence:
            print(json.dumps(receipt, sort_keys=True), file=evidence)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            print(f"cache-hit={str(receipt['restored']).lower()}", file=output)
        print(json.dumps(receipt, sort_keys=True))
    except Refused as failure:
        parser.exit(1, f"Gradle repository restore refused: {failure}\n")
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, http.client.HTTPException,
            zipfile.BadZipFile, subprocess.CalledProcessError):
        parser.exit(1, "Gradle repository restore could not verify the Actions artifact.\n")


if __name__ == "__main__":
    main()
