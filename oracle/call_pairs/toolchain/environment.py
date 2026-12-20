"""Construct an unpacked Debian sysroot and observe only its offline toolchain."""

import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
from collections import deque
from pathlib import PurePosixPath

from .metadata import deb822, identity, package_file, require


_LOADER = "/lib64/ld-linux-x86-64.so.2"
_GCC_LIB = "/usr/lib/gcc/x86_64-linux-gnu/14"
_GCC_LIBEXEC = "/usr/libexec/gcc/x86_64-linux-gnu/14"
_BINUTILS = "/usr/bin/x86_64-linux-gnu-"
_GUEST_ENV = {"PATH": "/usr/bin", "LC_ALL": "C", "TZ": "UTC", "HOME": "/nonexistent",
              "TMPDIR": "/tmp"}


def archive_call(archive, member, args):
    with subprocess.Popen(["bsdtar", "-xOf", str(archive), member],
                          stdout=subprocess.PIPE) as data:
        try:
            output = subprocess.run(["bsdtar", *args], stdin=data.stdout, check=True,
                                    text=True, stdout=subprocess.PIPE, timeout=90).stdout
        finally:
            data.stdout.close()
        require(data.wait(timeout=20) == 0, f"cannot read data member: {archive}")
    return output


def construct(root, inputs, lock):
    """Use package data only. No maintainer scripts, installer state or host tools in root."""
    root.mkdir(mode=0o755)
    owners = {}
    for row in lock["packages"]:
        archive = package_file(inputs, row)
        members = subprocess.check_output(["bsdtar", "-tf", str(archive)], text=True,
                                          timeout=20).splitlines()
        data = [name for name in members if re.fullmatch(r"data\.tar(?:\.(?:xz|gz|zst|bz2))?", name)]
        control = [name for name in members
                   if re.fullmatch(r"control\.tar(?:\.(?:xz|gz|zst|bz2))?", name)]
        require(len(data) == len(control) == 1, f"expected one control and data tar in {row['name']}")
        records = list(deb822(archive_call(archive, control[0], ["-xOf", "-", "./control"])
                              .splitlines(keepends=True)))
        require(len(records) == 1 and all(records[0].get(field) == row[name] for field, name in
                (("Package", "name"), ("Version", "version"), ("Architecture", "architecture"))),
                f"binary control identity differs from lock: {row['name']}")
        listing = archive_call(archive, data[0], ["-tf", "-"])
        for name in listing.splitlines():
            path = PurePosixPath(name)
            require(not path.is_absolute() and ".." not in path.parts,
                    f"invalid package member: {name}")
            if name not in (".", "./") and not name.endswith("/"):
                key = "/" + path.as_posix()
                require(key not in owners, f"overlapping package file: {key}")
                owners[key] = row["name"]
        archive_call(archive, data[0], ["-xf", "-", "-C", str(root), "--no-same-owner",
                                       "--no-same-permissions"])
    for alias in ("bin", "sbin", "lib", "lib64"):
        (root / alias).symlink_to(f"usr/{alias}")
    for mountpoint in ("proc", "dev", "tmp", "work"):
        (root / mountpoint).mkdir()
    return owners


def root_digest(root):
    """Hash every entry without following symlinks or recording owners or times."""
    manifest = hashlib.sha256()

    def visit(path, relative):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            entry = ["directory", stat.S_IMODE(mode)]
        elif stat.S_ISREG(mode):
            entry = ["file", stat.S_IMODE(mode), identity(path)]
        else:
            require(stat.S_ISLNK(mode), f"unsupported root entry: {relative}")
            entry = ["symlink", os.readlink(path)]
        line = json.dumps([relative, *entry], sort_keys=True, separators=(",", ":"))
        manifest.update(line.encode("ascii") + b"\n")
        if stat.S_ISDIR(mode):
            for child in sorted(path.iterdir(), key=lambda child: os.fsencode(child.name)):
                visit(child, child.relative_to(root).as_posix())

    require(stat.S_ISDIR(root.lstat().st_mode), f"root is not a directory: {root}")
    visit(root, ".")
    return manifest.hexdigest()


def guest_path(root, guest):
    """Resolve symlinks with guest-root semantics, including absolute link targets."""
    require(guest.startswith("/") and not guest.startswith("//"), f"not a guest path: {guest}")
    pending = deque(guest.split("/"))
    resolved = []
    links = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if resolved:
                resolved.pop()
            continue
        local = root.joinpath(*resolved, part)
        if stat.S_ISLNK(local.lstat().st_mode):
            links += 1
            require(links <= 40, f"symlink loop: {guest}")
            target = os.readlink(local)
            if target.startswith("/"):
                resolved.clear()
            pending.extendleft(reversed(target.split("/")))
        else:
            resolved.append(part)
    return "/" + "/".join(resolved)


def guest_file(root, guest, owners, executable=False):
    path = guest_path(root, guest)
    local = root / path.lstrip("/")
    require(path in owners and local.is_file(), f"file has no locked owner: {guest} -> {path}")
    require(not executable or local.stat().st_mode & 0o111, f"not executable: {guest}")
    return path


def sandbox(root):
    command = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
               "--cap-drop", "ALL", "--ro-bind", str(root), "/", "--proc", "/proc",
               "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/tmp"]
    for key, value in _GUEST_ENV.items():
        command.extend(("--setenv", key, value))
    return command


def probe(root, arguments):
    record = subprocess.run([*sandbox(root), "--", *arguments], check=True, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    print(f"$ {shlex.join(arguments)}\n{record.stdout}{record.stderr}", end="", flush=True)
    return record.stdout, record.stderr


def check_selected(root, owners, actual, expected):
    actual_path = guest_file(root, actual, owners, executable=True)
    expected_path = guest_file(root, expected, owners, executable=True)
    require(actual_path == expected_path, f"tool substitution: {actual} instead of {expected}")
    return actual_path


def runtime_files(root, owners, program, *, shared=False):
    canonical = guest_file(root, program, owners, executable=not shared)
    elf = subprocess.check_output(["readelf", "-hW", "-lW", str(root / canonical.lstrip("/"))],
                                  text=True, env={**os.environ, "LC_ALL": "C"}, timeout=20)
    require(re.search(r"Class:\s+ELF64", elf)
            and re.search(r"Machine:\s+Advanced Micro Devices X86-64", elf),
            f"wrong ELF class or machine: {program}")
    interpreter = re.findall(r"Requesting program interpreter: ([^\]]+)\]", elf)
    require(interpreter == ([] if shared else [_LOADER]), f"unexpected interpreter: {program}")
    output, _ = probe(root, [_LOADER, "--list", program])
    result = {_LOADER: guest_file(root, _LOADER, owners, executable=True)}
    for line in output.splitlines():
        line = line.strip()
        if re.fullmatch(r"linux-vdso\.so\.1 \(0x[0-9a-f]+\)", line):
            continue
        match = re.fullmatch(r"(?:(\S+) => )?(/\S+) \(0x[0-9a-f]+\)", line)
        require(match, f"unresolved runtime entry for {program}: {line}")
        soname, path = match.groups()
        result[soname or path] = guest_file(root, path, owners)
    return result


def include_dirs(root, trace):
    _, marker, rest = trace.partition("#include <...> search starts here:\n")
    directories, end, _ = rest.partition("End of search list.")
    require(marker and end, "compiler did not report its header search path")
    candidates = [line.strip() for line in directories.splitlines()]
    require(candidates, "empty header search path")
    paths = [guest_path(root, candidate) for candidate in candidates]
    require(all((root / path.lstrip("/")).is_dir() for path in paths),
            "reported header search path is not a guest directory")
    return paths


def trace_tools(root, owners, trace, expected):
    """Resolve each absolute child argv[0] in the compiler dry run."""
    children = []
    for line in trace.splitlines():
        if not line.startswith(" "):
            continue
        words = shlex.split(line)
        if words:
            require(words[0].startswith("/"), f"unexpected compiler child command: {words[0]}")
            children.append(words[0])
    require(len(children) == len(expected), f"unexpected compiler child commands: {children}")
    return [check_selected(root, owners, actual, target)
            for actual, target in zip(children, expected)]


def observe(root, owners, pin):
    versions = {}
    tools = {}
    lookup = {}
    runtimes = {}
    files = {}

    def record(path, *, executable=False):
        canonical = guest_file(root, path, owners, executable=executable)
        if canonical not in files:
            files[canonical] = {"package": owners[canonical], **identity(root / canonical.lstrip("/"))}
        return canonical

    def runtime(path, *, shared=False):
        canonical = record(path, executable=not shared)
        if canonical not in runtimes:
            runtimes[canonical] = runtime_files(root, owners, path, shared=shared)
            for library in runtimes[canonical].values():
                record(library)

    as_path, ld_path, strip_path = (_BINUTILS + name for name in ("as", "ld.bfd", "strip"))
    for alias, target in (("/usr/bin/as", as_path), ("/usr/bin/ld.bfd", ld_path),
                          ("/usr/bin/strip", strip_path)):
        tools[alias] = check_selected(root, owners, alias, target)
        runtime(target)
        output, _ = probe(root, [alias, "--version"])
        versions[alias] = output.splitlines()[0]

    for name, command in pin["drivers"].items():
        driver = command[0]
        gcc = name.startswith("gcc-")
        cxx = name.endswith("-cxx")
        language = "c++" if cxx else "c"
        runtime(driver)
        output, _ = probe(root, [*command, "--version"])
        versions[driver] = output.splitlines()[0]
        if gcc:
            expected = [f"{_GCC_LIBEXEC}/{'cc1plus' if cxx else 'cc1'}",
                        as_path, f"{_GCC_LIBEXEC}/collect2"]
            for tool, target in (("as", as_path), ("ld.bfd", ld_path)):
                output, _ = probe(root, [*command, f"-print-prog-name={tool}"])
                check_selected(root, owners, output.strip(), target)
            runtime(f"{_GCC_LIB}/liblto_plugin.so", shared=True)
        else:
            expected = [driver, as_path, ld_path]
        flags = [*command, *pin["common_flags"]]
        selections = {}
        for optimization in pin["optimizations"]:
            _, trace = probe(root, [*flags, optimization, "-###", "-x", language, "/dev/null",
                                    "-o", "/tmp/probe"])
            selections[optimization] = trace_tools(root, owners, trace, expected)
        for child in expected:
            runtime(child)

        _, trace = probe(root, [*flags, "-E", "-v", "-x", language, "/dev/null",
                                "-o", "/dev/null"])
        output, _ = probe(root, [*command, "-print-search-dirs"])
        names = ["Scrt1.o", "crti.o", "crtbeginS.o", "crtendS.o", "crtn.o",
                 "libgcc.a", "libgcc_s.so", "libc.so"]
        if cxx:
            names.append("libstdc++.so")
        link_inputs = {}
        for file in names:
            found, _ = probe(root, [*command, f"-print-file-name={file}"])
            link_inputs[file] = record(found.strip())
        lookup[name] = {"driver": record(driver, executable=True), "dispatch": selections,
                        "header_dirs": include_dirs(root, trace),
                        "search_dirs": output.splitlines(), "link_inputs": link_inputs}
    headers = ["/usr/include/stdio.h", "/usr/include/linux/types.h",
               "/usr/include/x86_64-linux-gnu/bits/libc-header-start.h",
               "/usr/include/c++/14/vector", f"{_GCC_LIB}/include/stddef.h",
               "/usr/lib/llvm-19/lib/clang/19/include/stddef.h"]
    for path in headers:
        record(path)
    output, trace = probe(root, [f"{_GCC_LIBEXEC}/collect2", "-fuse-ld=bfd", "--version"])
    require(output.splitlines()[0] == versions["/usr/bin/ld.bfd"], "collect2 used unexpected linker")
    dispatch = [line.split() for line in trace.splitlines() if line.startswith("/")]
    require(len(dispatch) == 1 and dispatch[0][1:] == ["--version"], "unexpected collect2 dispatch")
    tools["gcc-collect2-linker"] = check_selected(root, owners, dispatch[0][0], ld_path)
    return {"schema": 1, "versions": versions, "tools": tools, "lookup": lookup,
            "runtime": runtimes, "files": files}
