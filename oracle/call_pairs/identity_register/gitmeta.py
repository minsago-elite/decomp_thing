"""Read Git object identities and a fixed set of pinned metadata blobs."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import subprocess


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def strict_json(data):
    def object_from(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key")
        return result

    def reject_number(_):
        raise ValueError("unexpected non-integer JSON number")

    return json.loads(data.decode("utf-8"), object_pairs_hook=object_from,
                      parse_float=reject_number, parse_constant=reject_number)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def relative_path(value):
    path = PurePosixPath(value)
    require(path.parts and not path.is_absolute() and ".." not in path.parts
            and value == path.as_posix() and "\\" not in value
            and all(ord(char) >= 32 for char in value), "invalid published path")
    return value


@dataclass(frozen=True)
class Object:
    path: str
    mode: str
    kind: str
    oid: str
    size: int | None

    def reference(self, revision):
        return {"revision": revision, "path": self.path, "mode": self.mode,
                "type": self.kind, "oid": self.oid, "bytes": self.size}


class Git:
    def __init__(self, root):
        self.root = root
        directory = self.run("rev-parse", "--absolute-git-dir", locate=True)
        self.directory = os.fsdecode(directory.removesuffix(b"\n"))

    def run(self, *args, locate=False):
        env = os.environ | {"GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1",
                            "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
        prefix = ["-C", self.root] if locate else ["--git-dir", self.directory, "--bare"]
        result = subprocess.run(
            ["git", *prefix, "--literal-pathspecs", *args], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=30,
        )
        require(result.returncode == 0, f"Git {args[0]} could not resolve pinned metadata")
        return result.stdout

    def revision(self, revision):
        require(re.fullmatch(r"[0-9a-f]{40}", revision), "expected immutable Git revision")
        require(self.run("rev-parse", "--verify", revision + "^{commit}").strip()
                == revision.encode(), "Git revision does not match pin")
        return self.run("rev-parse", revision + "^{tree}").decode("ascii").strip()

    def objects(self, revision, paths, *, children=False):
        if not paths:
            return {}
        for path in paths:
            relative_path(path)
        args = ("-r", "-t") if children else ()
        raw = self.run("ls-tree", "-zl", *args, "--full-tree", revision, "--", *paths)
        result = {}
        for record in raw.split(b"\0"):
            if not record:
                continue
            header, path = record.split(b"\t", 1)
            mode, kind, oid, size = header.decode("ascii").split()
            path = path.decode("utf-8")
            require(path not in result, "duplicate Git tree path")
            result[path] = Object(path, mode, kind, oid, None if size == "-" else int(size))
        return result

    def blob(self, oid):
        require(re.fullmatch(r"[0-9a-f]{40}", oid), "expected exact blob ID")
        return self.run("cat-file", "blob", oid)


class Metadata:
    """The profile authorizes bytes by role and exact blob identity.

    Callers can query opaque objects independently of the small content allowlist.
    Paths taken from manifests are used only for opaque lookups, except the two
    source locks whose paths come from the already authenticated quarantine.
    """

    def __init__(self, git, profile):
        self.git = git
        self.profile = profile
        self.references = {}

    def read(self, role, path=None):
        pin = self.profile["metadata"][role]
        if path is None:
            path = pin["path"]
        else:
            require("path" not in pin, "cannot override a fixed metadata path")
        revision = self.profile["revisions"][pin["revision"]]
        obj = self.git.objects(revision, [path]).get(path)
        require(obj and obj.mode == "100644" and obj.kind == "blob"
                and obj.oid == pin["blob"] and obj.size == pin["bytes"],
                f"{role} metadata object differs from pin")
        data = self.git.blob(obj.oid)
        require(len(data) == obj.size and sha256(data) == pin["sha256"],
                f"{role} metadata bytes differ from pin")
        self.references[role] = {"role": "input-binding", "commitment_kind": "sha256-and-git-blob",
                                 "access": "metadata-verified", "sha256": pin["sha256"],
                                 "source": obj.reference(revision)}
        return data

    def document(self, role, path=None):
        return strict_json(self.read(role, path))

    def opaque(self, revision_key, paths, kind):
        revision = self.profile["revisions"][revision_key]
        objects = self.git.objects(revision, paths)
        require(len(set(paths)) == len(paths) and objects.keys() == set(paths),
                "missing or duplicate opaque object references")
        require(all(obj.kind == kind and (kind != "blob" or obj.mode in ("100644", "100755"))
                    for obj in objects.values()), f"unexpected opaque {kind} mode or kind")
        return {path: obj.reference(revision) for path, obj in objects.items()}
