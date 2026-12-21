"""Collect and verify the guest invocations for the frozen diagnostics."""

from pathlib import Path

from oracle.call_pairs.compiler_controls.capture import (
    DATA, MAX_BYTES, MAX_STEP_SECONDS, file_identity, inventory, run_logged, sandbox_command,
    trace_commands,
)
from oracle.call_pairs.toolchain.__main__ import check_root, read_json, write_new
from oracle.call_pairs.toolchain.environment import guest_path
from oracle.call_pairs.toolchain.metadata import VerificationError, require

LIMITS = {"wall_seconds_per_step": MAX_STEP_SECONDS, "cpu_seconds_per_process": 30,
          "file_bytes": MAX_BYTES}


def read_record(path):
    record = read_json(path)
    require(isinstance(record, dict), f"expected a JSON object: {path}")
    return record


def valid_argv(argv):
    return isinstance(argv, list) and all(isinstance(arg, str) for arg in argv)


def historical_sandbox_command(root, work, args):
    """Replay the exact audit expectation from the frozen compiler-control base."""
    return [
        "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
        "--cap-drop", "ALL", "--ro-bind", str(root), "/", "--proc", "/proc",
        "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/tmp",
        "--setenv", "PATH", "/usr/bin", "--setenv", "LC_ALL", "C", "--setenv", "TZ", "UTC",
        "--setenv", "HOME", "/nonexistent", "--setenv", "TMPDIR", "/tmp",
        "--bind", str(work), "/work", "--chdir", "/work", "--", *args,
    ]


def tool_bindings(expected, pin, control, driver_path):
    return {
        "bindings": expected["bindings"],
        "versions": expected["versions"],
        "toolchain_files": expected["files"],
        "toolchain_runtime": expected["runtime"],
        "signed_release": pin["release"],
        "signed_index": pin["index"],
        "required_fingerprints": [{key: row[key] for key in ("primary", "signer")}
                                  for row in pin["keys"]],
        "control_profile": file_identity(DATA / "control.json"),
        "limits": LIMITS,
        "driver_identity": {"canonical": driver_path, "identity": expected["files"][driver_path]},
        "sources": {row["path"]: file_identity(DATA / row["path"]) for row in control["sources"]},
    }


def stage_output(argv, option="-o"):
    indexes = [i for i, arg in enumerate(argv) if arg == option]
    require(len(indexes) == 1 and indexes[0] + 1 < len(argv),
            f"unexpected effective {option} selection")
    return argv[indexes[0] + 1]


def effective_commands(expected, driver, opt, stage, args, inputs, outputs, log):
    choices = expected["tools"]
    children = expected["lookup"][driver]["dispatch"][opt]
    found = []

    def bind(role, command, canonical):
        found.append({"role": role, "canonical": canonical,
                      "identity": expected["files"][canonical], "argv": command})

    if stage.startswith("compile-"):
        canonical = choices["/usr/bin/as"]
        assembler = trace_commands(log, {"/usr/bin/as", canonical})
        require(len(assembler) == 1, "expected one locked GNU assembler command")
        assembler = assembler[0]
        require(stage_output(assembler) == outputs[0], "unexpected actual assembler output")
        assembly = [arg for arg in assembler[1:] if arg.endswith(".s")]
        stem = Path(inputs[0]).stem
        retain = "-save-temps=obj" in args
        listing = f"-Wa,-al={stem}.lst" in args
        require(len(assembly) == 1 and (
                assembly == [f"{stem}.s"] if retain else assembly[0].startswith("/tmp/")),
                "actual assembler input differs from the frozen recipe")
        require([arg for arg in assembler if arg.startswith("-al")] ==
                ([f"-al={stem}.lst"] if listing else []), "unexpected actual listing selection")
        frontend = trace_commands(log, {children[0]})
        require(bool(frontend), "effective compiler command missing")
        previous = inputs[0]
        for i, command in enumerate(frontend):
            flags = command[1:]
            require(previous in flags, "compiler command chain does not consume previous output")
            role = "preprocess" if "-E" in flags else "compile" if retain else "preprocess+compile"
            require(("-E" in flags) == (retain and i == 0), "unexpected preprocessing split")
            previous = stage_output(command)
            bind(role, command, children[0])
        require(previous == assembly[0] and (retain == (len(frontend) > 1)),
                "assembler does not consume the recorded compiler output")
        bind("assemble", assembler, canonical)
    elif stage == "link":
        canonical = choices["/usr/bin/ld.bfd"]
        linker = trace_commands(log, {"/usr/bin/ld.bfd", canonical})
        require(len(linker) == 1 and "GNU ld (GNU Binutils for Debian)" in log,
                "expected one locked BFD command")
        linker = linker[0]
        mapped = "-Wl,-v,-Map,link.map" in args
        require(stage_output(linker) == "rich"
                and [arg for arg in linker if arg in inputs] == inputs,
                "unexpected effective BFD input order or output")
        maps = [linker[i:i + 2] for i, arg in enumerate(linker) if arg == "-Map"]
        require(maps == ([["-Map", "link.map"]] if mapped else []), "unexpected BFD map selection")
        if children[-1] != canonical:
            wrapper = trace_commands(log, {children[-1]})
            require(len(wrapper) == 1 and stage_output(wrapper[0]) == "rich"
                    and [arg for arg in wrapper[0] if arg in inputs] == inputs,
                    "unexpected linker wrapper")
            bind("link driver", wrapper[0], children[-1])
        bind("link", linker, canonical)
    elif stage == "strip":
        bind("strip", args, choices["/usr/bin/strip"])
    return found


def read_trace(attempt, stage):
    return "\n".join((attempt / f"{stage}.{channel}").read_text(encoding="utf-8")
                     for channel in ("stderr", "stdout"))


def collect(attempt, root, receipt, expected, pin, control, driver, opt, variant, steps):
    attempt.mkdir(mode=0o700)
    work = attempt / "work"
    work.mkdir(mode=0o700)
    record = {
        "driver": driver, "optimization": opt, "variant": variant, "steps": [],
        "root": str(root), "receipt": str(receipt), "status": "unavailable",
        "planned_steps": [{"stage": stage, "argv": sandbox_command(root, work, args)}
                          for stage, args, _, _ in steps],
    }
    write_new(attempt / "plan.json", record)
    try:
        record.update(tool_bindings(expected, pin, control,
                                    guest_path(root, pin["drivers"][driver][0])))
        record["receipt_identity"] = file_identity(receipt)
        for name, commitment in record["sources"].items():
            (work / name).write_bytes((DATA / name).read_bytes())
            require(file_identity(work / name) == commitment, f"source copy drift: {name}")
        for stage, args, inputs, outputs in steps:
            before = inventory(work)
            require(not before.keys() & set(outputs), f"pre-existing {stage} output")
            step = {"stage": stage, "args": args, "inputs": {name: before[name] for name in inputs}}
            record["steps"].append(step)
            result = run_logged(sandbox_command(root, work, args), attempt, stage,
                                before_launch=lambda: check_root(root, receipt, expected))
            step["result"] = file_identity(attempt / f"{stage}.result.json")
            step["invocation"] = file_identity(attempt / f"{stage}.invocation.json")
            after = inventory(work)
            step["created"] = {name: after[name] for name in after.keys() - before.keys()}
            require(result["returncode"] == 0, f"{stage} failed: {result.get('error', result['returncode'])}")
            require(all(after.get(name) == value for name, value in before.items()),
                    f"{stage} changed an existing artifact")
            require(set(outputs) <= step["created"].keys(), f"{stage}: missing expected output")
            step["outputs"] = {name: after[name] for name in outputs}
            effective = effective_commands(expected, driver, opt, stage, args, inputs, outputs,
                                           read_trace(attempt, stage))
            require(all(guest_path(root, row["argv"][0]) == row["canonical"] for row in effective),
                    f"{stage}: effective tool path drift")
            expected_created = created_files(outputs, effective)
            require(step["created"].keys() == expected_created, f"{stage}: unexpected artifacts")
            step["effective"] = effective
        record["status"] = "captured"
    except (VerificationError, OSError, ValueError, KeyError) as exc:
        record["reason"] = str(exc)
    finally:
        try:
            record["files"] = inventory(work)
        except (VerificationError, OSError) as exc:
            record.update(status="unavailable", inventory_error=str(exc))
        write_new(attempt / "capture.json", record)
    return record


def created_files(outputs, effective):
    names = set(outputs)
    for row in effective:
        if row["role"] in {"preprocess", "compile"}:
            path = stage_output(row["argv"])
            require(Path(path).name == path, "unexpected retained compiler output path")
            names.add(path)
    return names


def verify_result(attempt, stage, command):
    invocation_path = attempt / f"{stage}.invocation.json"
    result_path = attempt / f"{stage}.result.json"
    file_identity(invocation_path)
    file_identity(result_path)
    invocation = read_record(invocation_path)
    result = read_record(result_path)
    require(valid_argv(command) and bool(command) and isinstance(result["start"], str)
            and invocation == {"argv": command, "returncode": None, "start": result["start"]}
            and type(result["returncode"]) is int and result["returncode"] == 0
            and result["argv"] == command,
            f"mismatched or unsuccessful invocation: {stage}")
    logs = {channel: file_identity(attempt / f"{stage}.{channel}")
            for channel in ("stdout", "stderr")}
    require(result["logs"] == logs, f"changed logs: {stage}")


def verify_steps(attempt, record, steps, expected, root, logical_work, *, original=False, historical=False):
    """Verify the retained producer/use chain without dispatching any command."""
    require(record["status"] == "captured", record.get("reason", "capture unavailable"))
    require(not attempt.is_symlink() and not (attempt / "work").is_symlink(),
            "symlinked attempt or workspace")
    retained_steps = record["steps"]
    require(isinstance(retained_steps, list) and len(retained_steps) == len(steps)
            and all(isinstance(step, dict) for step in retained_steps),
            "incomplete or malformed capture ledger")
    metadata = {"capture.json", "plan.json", "work"}
    metadata.update(f"{stage}.{suffix}" for stage, _, _, _ in steps
                    for suffix in ("stdout", "stderr", "invocation.json", "result.json"))
    require({path.name for path in attempt.iterdir()} == metadata,
            "missing or unexpected invocation artifacts")
    plan_path = attempt / "plan.json"
    file_identity(plan_path)
    plan = read_record(plan_path)
    require(plan and all(record.get(key) == value for key, value in plan.items()
                         if key not in {"steps", "status"})
            and plan["steps"] == [] and plan["status"] == "unavailable"
            and {"driver", "optimization", "variant", "root", "receipt", "planned_steps"} <= plan.keys(),
            "changed pre-run plan")
    files = inventory(attempt / "work")
    require(files == record["files"], "mixed build or changed artifact inventory")
    command_for = historical_sandbox_command if original or historical else sandbox_command
    planned = [{"stage": stage, "argv": command_for(root, logical_work, args)}
               for stage, args, _, _ in steps]
    require(record["planned_steps"] == planned, "unfrozen command or capture mode")
    available = {name: files[name] for stage, _, inputs, _ in steps
                 if stage.startswith("compile-") for name in inputs}
    effective = {}
    for step, (stage, args, inputs, outputs), planned_step in zip(retained_steps, steps, planned, strict=True):
        require((step["stage"], step["args"]) == (stage, args), "changed recorded flags or stage")
        require(step["inputs"] == {name: available[name] for name in inputs},
                f"mixed consumed artifacts: {stage}")
        require(step["outputs"] == {name: files[name] for name in outputs}
                and not available.keys() & step["outputs"].keys(), f"mixed producer output: {stage}")
        verify_result(attempt, stage, planned_step["argv"])
        require(step["result"] == file_identity(attempt / f"{stage}.result.json"),
                f"changed result record: {stage}")
        actual = effective_commands(expected, record["driver"], record["optimization"], stage, args,
                                    inputs, outputs, read_trace(attempt, stage))
        effective[stage] = actual
        created = {name: files[name] for name in created_files(outputs, actual)}
        if original and (stage.startswith("compile-") or stage == "link"):
            tool = actual[-1]
            require(step["tool"] == {key: tool[key] for key in ("canonical", "identity", "argv")},
                    f"original tool drift: {stage}")
        if not original:
            require(step["effective"] == actual and step["created"] == created
                    and step["invocation"] == file_identity(attempt / f"{stage}.invocation.json"),
                    f"changed effective tool or created-artifact record: {stage}")
        require(not available.keys() & created.keys(), f"reused captured artifact: {stage}")
        available.update(created)
    require(available == files, "unbound workspace artifacts")
    return effective
