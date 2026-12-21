"""Authenticate the fixed historical inputs before any observation is read."""

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import os
import re
import stat

from .canonical import canonical, digest, file_identity, load, require

BASE = "dfdde19c95351c97f759b31a4c28ffed471c2dd7"
PRODUCING = "9de36b302b7ccca3be084708d83a338ec557b3ab"
INTEGRATED = "dd7ef0ca336331415e96b0b15ae5303ad79ca49f"
REGISTRATION = "22733cafcf563bec93ad347a1f2793a07da3c49a"
POLICY = "47b9f6f1838dc0c42a9400d12ca63f8b979cb6c066b05fdb8d0b66fde497fddf"
ATTACHMENTS = (181491, "da8d30b7fe79fdb6fb956c9e4b4f260194a3cdaf60014b69102f51e25f872bbb")
SCOPE = (2792, "3b4ef4762d02ba288e5ce5a2c73b230570925dafee85ae61d0fcb13c95827ad5")
INVENTORIES = {
    "original": (3258282, "39d74bc7e5b612ff14178e0ab65bd9ec5739266d5f2f55cb9a05e21300a73468"),
    "integrated": (3258146, "d7849ea1f083fa5e73b9965e50a31541cd0773c4282b06427aef8cbb658eb941"),
}
WORK = "36c2500d7588917f5c6a269f38ca5d861915ef630e82cdc857b473ee62c9dffc"
SUMMARY = "3830bd4043e9bba1dbfa4064cdf2a1ac02e6d21f1fec7ed0b287ca580ec02632"
RANGES = "7042c2431878d4983e6c79fcb5440f1d0b136dd8826496544a08e3c5db5685bc"
CELLS = ("clang-c-O0", "clang-c-O2", "gcc-c-O0", "gcc-c-O2")


def read_regular(path):
    """The descriptor is checked before reading and is never opened through a link."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "nonregular or aliased file")
        return stream.read()


def private_path(path):
    root = Path.cwd() / "build"
    path = Path(os.path.abspath(path))
    require(path.is_relative_to(root) and path.resolve() == path,
            "private path must be inside this checkout's build directory")
    return path


def inventory_key(key):
    require(isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9._+/-]+", key)
            and not set(key.split("/")) & {"", ".", ".."}, "invalid attachment path")
    return key


def entries(root):
    """Enumerate every named file without following symbolic links."""
    require(root.resolve() == root and stat.S_ISDIR(root.lstat().st_mode),
            "invalid attachment directory")
    result = {}
    for directory, subdirs, names in os.walk(root, followlinks=False):
        require(all(stat.S_ISDIR((Path(directory) / sub).lstat().st_mode) for sub in subdirs),
                "linked attachment directory")
        for name in names:
            path = Path(directory) / name
            result[inventory_key(path.relative_to(root).as_posix())] = path
    return result


def committed_inventory(raw):
    table = load(raw)
    require(isinstance(table, dict) and canonical(table) == raw, "invalid inventory encoding")
    for key, entry in table.items():
        inventory_key(key)
        require(isinstance(entry, list) and len(entry) == 2 and type(entry[0]) is int
                and entry[0] >= 0 and isinstance(entry[1], str)
                and re.fullmatch("[0-9a-f]{64}", entry[1]), "invalid inventory row")
    return table


def check_inventory(root, raw, count):
    expected = committed_inventory(raw)
    observed = entries(root)
    require(expected.keys() == observed.keys() and len(expected) == count, "attachment set differs")
    files = {}
    for key, path in observed.items():
        data = read_regular(path)
        require(file_identity(data) == expected[key], f"attachment identity differs: {key}")
        files[key] = data
    return files


def verified_attachments(root):
    raw = read_regular(root / "attachments.json")
    require(tuple(file_identity(raw)) == ATTACHMENTS, "external attachment commitment differs")
    expected = committed_inventory(raw)
    observed = entries(root)
    require(expected.keys() | {"attachments.json"} == observed.keys()
            and len(expected) == 1310 and "attachments.json" not in expected,
            "attachment set differs")
    files = {}
    for key, entry in expected.items():
        data = read_regular(observed[key])
        require(file_identity(data) == entry, f"attachment identity differs: {key}")
        files[key] = data
    return raw, files


def copy_inputs(origin, scope, destination):
    destination = private_path(destination)
    raw, files = verified_attachments(origin)
    scope = read_regular(scope)
    require(tuple(file_identity(scope)) == SCOPE, "external scope commitment differs")
    destination.mkdir(mode=0o700)
    for key, data in {"attachments.json": raw, **files}.items():
        path = destination / "input" / key
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    (destination / "scope.json").write_bytes(scope)


@dataclass(frozen=True)
class HistoricalInputs:
    root: Path
    files: dict
    scope: dict
    ranges: dict

    def tree(self, tree, name):
        return self.files[f"{tree}/{name}"]

    @classmethod
    def read(cls, root):
        root = private_path(root)
        _, files = verified_attachments(root / "input")
        scope = read_regular(root / "scope.json")
        require(tuple(file_identity(scope)) == SCOPE, "external scope commitment differs")
        ranges = files["machine-elf-ranges.json"]
        require(digest(ranges) == RANGES, "external machine range commitment differs")
        work = files["work-inventory.json"]
        require(digest(work) == WORK, "external work commitment differs")
        work_table = committed_inventory(work)
        for tree, (total, sha) in INVENTORIES.items():
            raw = files[f"{tree}/inventory.json"]
            expected = committed_inventory(raw)
            prefix = f"{tree}/acceptance/"
            actual = {key[len(prefix):]: file_identity(data) for key, data in files.items()
                      if key.startswith(prefix)}
            require(digest(raw) == sha and expected == actual and len(actual) == 594
                    and sum(size for size, _ in actual.values()) == total,
                    f"{tree} acceptance inventory differs")
            require({key: entry for key, entry in actual.items() if "/work/" in key}
                    == work_table and len(work_table) == 136, f"{tree} work inventory differs")
            require(digest(files[prefix + "inspection/summary.json"]) == SUMMARY,
                    f"{tree} inspection summary differs")
        return cls(root, files, load(scope), load(ranges))

    def recorded_path(self, tree, name, variant, capture):
        """Return inert path fields following the original matrix's archived invocation."""
        run = load(self.tree(tree, "acceptance/run.json"))
        argv = run["argv"]
        require(isinstance(argv, list) and len(argv) == 7 and argv[1] == "run",
                "invalid retained matrix invocation")
        command = PurePosixPath(argv[0])
        require(command.is_absolute() and command.parts[-4:] ==
                ("oracle", "call_pairs", "compiler_controls", "__main__.py"),
                "invalid retained matrix entry point")
        paths = [command.parents[3] / value for value in argv[2:]]
        require(all(p.is_relative_to(command.parents[3] / "build") and ".." not in p.parts
                    for p in paths) and len(set(paths)) == 5, "invalid retained path relations")
        output, measured_root, measured_receipt, rebuild_root, rebuild_receipt = paths
        root, receipt = (rebuild_root, rebuild_receipt) if variant == "rebuild" else (
            measured_root, measured_receipt)
        require((capture["root"], capture["receipt"]) == (str(root), str(receipt)),
                "recorded root or receipt path differs")
        return root, receipt, output / name / variant / "work"
