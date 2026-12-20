"""Collect bounded development artifacts from the locked compiler profiles."""

from datetime import datetime, timezone
from pathlib import Path
import platform
import resource
import shlex
import stat
import subprocess
import time

from oracle.call_pairs.toolchain.__main__ import (
    _BUILD, check_root, read_json, separate, write_new,
)
from oracle.call_pairs.toolchain.environment import guest_path, sandbox
from oracle.call_pairs.toolchain.metadata import VerificationError, identity, require


DATA = _BUILD.parent / "benchmarks/call-pairs/development/compiler-controls"
MAX_BYTES = 16 * 1024 * 1024
MAX_STEP_SECONDS = 45
VARIANTS = ("measured", "capture-off", "rebuild")


def file_identity(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES,
            f"not a bounded regular control artifact: {path}")
    return identity(path)


def inventory(directory):
    return {path.name: file_identity(path) for path in sorted(directory.iterdir())}


def compare_identities(left, right):
    return {name: [left.get(name), right.get(name)] for name in sorted(left.keys() | right.keys())
            if left.get(name) != right.get(name)}


def registered_control(pin):
    control = read_json(DATA / "control.json")
    require(control["schema"] == 1, "unknown authored control version")
    for source in control["sources"]:
        name = source["path"]
        require(Path(name).name == name and name.endswith(".c"), "invalid source path")
        require(file_identity(DATA / name)["sha256"] == source["sha256"],
                f"published source differs: {name}")
    require(all(name in pin["drivers"] and name.endswith("-c") for name in control["drivers"]),
            "unregistered C driver")
    require([cell["optimization"] for cell in control["cells"]] == pin["optimizations"],
            "control settings differ from locked optimization matrix")
    return control


def recipe(control, pin, expected, driver, opt, variant):
    flags = [*pin["drivers"][driver], *pin["common_flags"], opt, "-v"]
    capture = variant != "capture-off"
    steps = []
    objects = []
    for source in control["sources"]:
        name = source["path"]
        stem = Path(name).stem
        obj = f"{stem}.o"
        objects.append(obj)
        instrumentation = ["-save-temps=obj", f"-Wa,-al={stem}.lst"] if capture else []
        required = [obj, f"{stem}.s", f"{stem}.lst"] if capture else [obj]
        steps.append((f"compile-{stem}", flags + instrumentation + ["-c", name, "-o", obj],
                      [name], required))
    link_flags = ["-Wl,-v,-Map,link.map"] if capture else ["-Wl,-v"]
    steps.extend([
        ("link", flags + objects + link_flags + ["-o", "rich"], objects,
         ["rich", "link.map"] if capture else ["rich"]),
        ("strip", [expected["tools"]["/usr/bin/strip"], "--strip-all", "-o", "stripped", "rich"],
         ["rich"], ["stripped"]),
        ("run-rich", ["/work/rich"], ["rich"], []),
        ("run-stripped", ["/work/stripped"], ["stripped"], []),
    ])
    return steps


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BYTES, MAX_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sandbox_command(root, work, args):
    command = sandbox(root)
    chdir = command.index("--chdir")
    del command[chdir:chdir + 2]
    return [*command, "--bind", str(work), "/work", "--chdir", "/work", "--", *args]


def run_logged(command, directory, stem, *, before_launch=None):
    started = time.monotonic()
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    paths = {key: directory / f"{stem}.{key}" for key in ("stdout", "stderr")}
    result = {"argv": command, "start": utc_now(), "returncode": None}
    write_new(directory / f"{stem}.invocation.json", result)
    with paths["stdout"].open("xb") as out, paths["stderr"].open("xb") as err:
        try:
            if before_launch is not None:
                before_launch()
            # The full-root check immediately precedes the isolated dispatch.
            process = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                     timeout=MAX_STEP_SECONDS, preexec_fn=limits)
            result["returncode"] = process.returncode
        except (VerificationError, OSError, subprocess.SubprocessError, ValueError) as exc:
            result["error"] = str(exc)
    final = resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update({
        "elapsed_seconds": time.monotonic() - started,
        "end": utc_now(),
        "child_user_seconds": final.ru_utime - usage.ru_utime,
        "child_system_seconds": final.ru_stime - usage.ru_stime,
        "process_children_peak_rss_kib_so_far": final.ru_maxrss,
        "logs": {key: file_identity(path) for key, path in paths.items()},
    })
    write_new(directory / f"{stem}.result.json", result)
    return result


def trace_commands(text, choices):
    commands = []
    for line in text.splitlines():
        word = line.lstrip().split(maxsplit=1)
        if not word or word[0].strip('"') not in choices:
            continue
        commands.append(shlex.split(line))
    return commands


def selected_tools(root, expected, stage, args, log, inputs, outputs):
    """Read real child commands emitted by -v, including GCC collect2's BFD argv."""
    keys = expected["tools"]
    if stage.startswith("compile-"):
        canonical = keys["/usr/bin/as"]
        found = trace_commands(log, {"/usr/bin/as", canonical})
        require(len(found) == 1, "expected one GNU assembler invocation")
        command = found[0]
        require(command.count("-o") == 1 and command.index("-o") + 1 < len(command)
                and command[command.index("-o") + 1] == outputs[0], "unexpected assembler output")
        assembly = [arg for arg in command[1:] if arg.endswith(".s")]
        require(len(assembly) == 1, "expected exactly one actual assembler input")
        if len(outputs) == 3:
            require(assembly == [outputs[1]] and f"-al={outputs[2]}" in command,
                    "listing does not belong to the actual assembly invocation")
        else:
            require(assembly[0].startswith("/tmp/")
                    and not any(arg.startswith("-al") for arg in command)
                    and not any(arg == "-save-temps=obj" for arg in args),
                    "unexpected active capture")
    else:
        canonical = keys["/usr/bin/ld.bfd"]
        found = trace_commands(log, {"/usr/bin/ld.bfd", canonical})
        require(len(found) == 1 and "GNU ld (GNU Binutils for Debian)" in log,
                "expected one GNU BFD linker invocation")
        command = found[0]
        require(command.count("-o") == 1 and command.index("-o") + 1 < len(command)
                and command[command.index("-o") + 1] == outputs[0]
                and all(command.count(obj) == 1 for obj in inputs), "unexpected linker inputs")
        maps = [command[index:index + 2] for index, arg in enumerate(command) if arg == "-Map"]
        require(maps == ([["-Map", outputs[1]]] if len(outputs) == 2 else []),
                "unexpected link map selection")
    require(guest_path(root, command[0]) == canonical, "selected tool path drift")
    return {"canonical": canonical, "identity": expected["files"][canonical], "argv": command}


def capture_attempt(root, receipt_path, expected, pin, control, driver, opt, variant, attempt):
    attempt.mkdir(mode=0o700)
    work = attempt / "work"
    work.mkdir(mode=0o700)
    for source in control["sources"]:
        name = source["path"]
        (work / name).write_bytes((DATA / name).read_bytes())
        require(file_identity(work / name)["sha256"] == source["sha256"],
                f"staged source differs: {name}")
    steps = recipe(control, pin, expected, driver, opt, variant)
    record = {
        "driver": driver, "optimization": opt, "variant": variant,
        "host": platform.uname()._asdict(), "root": str(root), "receipt": str(receipt_path),
        "bindings": expected["bindings"], "versions": expected["versions"],
        "signed_release": pin["release"], "signed_index": pin["index"],
        "required_fingerprints": [{key: keypin[key] for key in ("primary", "signer")}
                                  for keypin in pin["keys"]],
        "toolchain_files": expected["files"], "toolchain_runtime": expected["runtime"],
        "control_profile": file_identity(DATA / "control.json"),
        "limits": {"wall_seconds_per_step": MAX_STEP_SECONDS, "cpu_seconds_per_process": 30,
                   "file_bytes": MAX_BYTES},
        "planned_steps": [{"stage": stage, "argv": sandbox_command(root, work, args)}
                          for stage, args, _, _ in steps],
        "steps": [],
        "status": "unavailable",
    }
    write_new(attempt / "plan.json", record)
    try:
        record["receipt_identity"] = file_identity(receipt_path)
        driver_path = guest_path(root, pin["drivers"][driver][0])
        require(driver_path in expected["files"], "driver does not resolve to a locked file")
        record["driver_identity"] = {"canonical": driver_path, "identity": expected["files"][driver_path]}
        for stage, args, inputs, outputs in steps:
            produced = set(inventory(work))
            require(not produced.intersection(outputs), f"unexpected pre-existing {stage} output")
            before = {name: file_identity(work / name) for name in inputs}
            command = sandbox_command(root, work, args)
            result = run_logged(command, attempt, stage,
                                before_launch=lambda: check_root(root, receipt_path, expected))
            record["steps"].append({"stage": stage, "args": args, "inputs": before,
                                    "result": file_identity(attempt / f"{stage}.result.json")})
            require(result["returncode"] == 0, f"{stage} failed: {result.get('error', result['returncode'])}")
            require(before == {name: file_identity(work / name) for name in inputs},
                    f"{stage} changed its declared inputs")
            record["steps"][-1]["outputs"] = {name: file_identity(work / name) for name in outputs}
            if stage.startswith("compile-") or stage == "link":
                log = (attempt / f"{stage}.stderr").read_text()
                log += "\n" + (attempt / f"{stage}.stdout").read_text()
                record["steps"][-1]["tool"] = selected_tools(root, expected, stage, args, log,
                                                             inputs, outputs)
        record["status"] = "captured"
    except (VerificationError, OSError, ValueError, IndexError) as exc:
        record["error"] = str(exc)
    finally:
        try:
            record["files"] = inventory(work)
        except (VerificationError, OSError) as exc:
            record["status"] = "unavailable"
            record["inventory_error"] = str(exc)
        write_new(attempt / "capture.json", record)
    return record


def verify_binding(attempt, record, steps, root):
    """Recheck the producer/use chain, rather than trust loose paths in a directory."""
    require(record["status"] == "captured", record.get("error", "capture unavailable"))
    require(len(record["steps"]) == len(steps), "incomplete capture ledger")
    work = attempt / "work"
    require(not attempt.is_symlink() and not work.is_symlink(), "symlinked attempt or workspace")
    files = inventory(work)
    require(files == record["files"], "mixed build or changed artifact inventory")
    produced = {}
    for step, (stage, args, inputs, outputs) in zip(record["steps"], steps, strict=True):
        require((step["stage"], step["args"]) == (stage, args), "command or capture mode drift")
        result_path = attempt / f"{stage}.result.json"
        require(file_identity(result_path) == step["result"], f"changed invocation: {stage}")
        result = read_json(result_path)
        require(result["returncode"] == 0 and result["argv"] == sandbox_command(root, work, args),
                f"unsuccessful or mismatched invocation: {stage}")
        require(all(file_identity(attempt / f"{stage}.{key}") == result["logs"][key]
                    for key in ("stdout", "stderr")), f"changed tool trace: {stage}")
        require(step["inputs"] == {name: produced.get(name, files[name]) for name in inputs},
                f"mixed producer/use identities: {stage}")
        require(step["outputs"] == {name: files[name] for name in outputs}
                and not produced.keys() & step["outputs"].keys(), f"mixed producer output: {stage}")
        produced.update(step["outputs"])
