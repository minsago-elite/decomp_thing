"""Immediate-data provenance graph for one retained attempt."""

from dataclasses import dataclass, field
from posixpath import normpath

from .canonical import aid, commitment, digest, installed_path, load, require
from .history import CONTROL, OBSERVED, PACKAGES, POLICY_PATH, PROFILE, PROCEDURE, REGISTRATION_PATH
from .inputs import BASE, POLICY, PRODUCING, REGISTRATION
from .supplement import GUEST_PATH

CHECKS = ("expectations", "graph", "twin", "capture-raw", "capture-header-normalized",
          "capture-descriptor-masked", "rebuild", "mapping", "dwarf-census", "machine-census",
          "association", "conservation")
ATTESTATIONS = ("signed-inputs", "local-provenance", "compiler-lineage", "decoder-lineage",
                "independent-authentication", "witnessed-custody", "access-order",
                "independent-replay", "non-author-review")


def _ordered(values):
    return sorted(set(values))


@dataclass
class Graph:
    artifacts: dict = field(default_factory=dict)
    identities: dict = field(default_factory=dict)
    steps: list = field(default_factory=list)
    missing_link_inputs: set = field(default_factory=set)
    disputed_link_inputs: dict = field(default_factory=dict)

    def bind_link_input(self, path, guest, installed, faults):
        if guest in installed:
            return installed[guest]
        reason = faults.get(guest, "missing-input")
        if reason == "missing-input":
            self.missing_link_inputs.add(path)
        else:
            self.disputed_link_inputs[path] = reason
        return None

    def link_check(self, evidence):
        reasons = set(self.disputed_link_inputs.values())
        if self.missing_link_inputs:
            reasons.add("missing-input")
        status = "fail" if "artifact-mismatch" in reasons else "unavailable" if reasons else "pass"
        return {"kind": "graph", "status": status, "evidence": evidence, "reasons": sorted(reasons)}

    def add(self, path, data, role, inputs=(), step=None):
        key = aid(path)
        require(key not in self.artifacts, "duplicate artifact")
        self.artifacts[key] = {"id": key, "path": path, "role": role, "bytes": len(data),
                               "sha256": digest(data), "inputs": _ordered(inputs), "step": step}
        return key

    def identity(self, key, kind, name, version, files):
        require(key not in self.identities and files and set(files) <= self.artifacts.keys(),
                "identity-mismatch")
        self.identities[key] = {"id": key, "kind": kind, "name": name, "version": version,
                                "files": _ordered(files)}
        return key

    def schema_step(self, stage, runner, commands, invocation, result, status="complete", reasons=()):
        index = len(self.steps)
        outputs = [key for key, value in self.artifacts.items() if value["step"] == index]
        output_set = set(outputs)
        inputs = {dep for key in outputs for dep in self.artifacts[key]["inputs"] if dep not in output_set}
        inputs.update(dep for cmd in commands for dep in cmd["inputs"] if dep not in output_set)
        self.steps.append({"index": index, "stage": stage, "runner": runner, "effective": commands,
                           "invocation": invocation, "result": result, "inputs": sorted(inputs),
                           "outputs": sorted(outputs), "status": status,
                           "exit": 0 if not stage.startswith("inspect-") else None, "reasons": sorted(reasons)})

    def verify(self):
        complete, visited = set(), set()

        def visit(key):
            require(key not in visited and key in self.artifacts, "graph cycle or missing artifact")
            if key in complete:
                return
            row = self.artifacts[key]
            visited.add(key)
            for dep in row["inputs"]:
                visit(dep)
                previous = self.artifacts[dep]["step"]
                require(row["step"] is None or previous is None or previous <= row["step"],
                        "future graph dependency")
            visited.remove(key)
            complete.add(key)

        for key in self.artifacts:
            visit(key)
        for step in self.steps:
            for output in step["outputs"]:
                require(self.artifacts[output]["step"] == step["index"], "step output mismatch")
            for command in step["effective"]:
                require(command["tool"] in self.identities
                        and (command["trace"] is None or command["trace"] in self.artifacts)
                        and set(command["inputs"]) <= self.artifacts.keys()
                        and set(command["outputs"]) <= set(step["outputs"]),
                        "command graph mismatch")


def version_name(path, lock, driver):
    if path == lock["tools"]["/usr/bin/as"]:
        return "/usr/bin/as", "assembler"
    if path == lock["tools"]["/usr/bin/ld.bfd"]:
        return "/usr/bin/ld.bfd", "linker"
    if path == lock["tools"]["/usr/bin/strip"]:
        return "/usr/bin/strip", "stripper"
    return ("/usr/bin/gcc-14" if driver == "gcc-c" else "/usr/bin/clang-19"), "driver"


def _command(tool, argv, inputs, outputs, trace=None):
    return {"tool": tool, "argv": argv, "trace": trace, "inputs": _ordered(inputs), "outputs": _ordered(outputs)}


def _work_role(name):
    if name in ("rich", "stripped"):
        return name + "-elf"
    return {".c": "source-c", ".s": "assembly", ".lst": "listing", ".o": "object",
            ".map": "link-map"}.get("." + name.rsplit(".", 1)[-1], "attempt-file")


def link_input_path(value, lock):
    """Resolve only the pinned root layout and recorded absolute aliases."""
    require(value.startswith("/") and not value.startswith("//"), "invalid link-map input path")
    normalized = normpath(value)
    aliases = {
        alias: canonical for runtime in lock["runtime"].values()
        for alias, canonical in runtime.items() if alias.startswith("/")
    }
    if normalized in aliases:
        return aliases[normalized]
    if normalized.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/")):
        return "/usr" + normalized
    return normalized


def history_graph(inputs, cell, base, lock, profile, effective, observed, environment, link_faults):
    graph = Graph()
    prefix = f"{cell}/measured/"
    archive = {key.removeprefix("original/acceptance/"): raw for key, raw in inputs.files.items()
               if key.startswith("original/acceptance/")}
    base_ids = {}
    for path, raw in base.items():
        role = {REGISTRATION_PATH: "registration", CONTROL: "profile", PROFILE: "profile",
                OBSERVED: "tool-lock", PACKAGES: "tool-lock"}.get(path, "tool-input")
        base_ids[path] = graph.add("base/" + path, raw, role)
    external = {
        "inventory": graph.add("external/inventory.json", inputs.tree("original", "inventory.json"),
                               "expected-inventory"),
        "receipt": graph.add("external/receipt-measured.json", inputs.tree("original", "receipt-measured.json"),
                             "installation-receipt"),
        "scope": graph.add("external/scope.json", (inputs.root / "scope.json").read_bytes(), "inspection-evidence"),
        "ranges": graph.add("external/machine-elf-ranges.json", inputs.files["machine-elf-ranges.json"],
                            "inspection-evidence"),
    }
    signed = [graph.add(path, inputs.files[path], role)
              for path, role in [("signed/InRelease", "signed-release"), ("signed/Packages.xz", "signed-index"),
                                  *(("signed/" + key["name"], "tool-input") for key in profile["keys"])]]
    for key, specification in environment.items():
        files = []
        for path, data in specification["files"].items():
            if aid(path) not in graph.artifacts:
                graph.add(path, data, "producer-file" if path.startswith("producer/") else "reader-file")
            files.append(aid(path))
        graph.identity(key, specification["kind"], specification["name"], specification["version"], files)
    installed = {guest: graph.add(installed_path(guest), raw, "tool-file")
                 for guest, (_, raw) in observed.items() if guest != GUEST_PATH}
    if GUEST_PATH in observed:
        path, raw = observed[GUEST_PATH]
        package = graph.add(path, inputs.files[path], "tool-input", [*signed, base_ids[PACKAGES]])
        installed[GUEST_PATH] = graph.add(installed_path(GUEST_PATH), raw, "tool-file",
                                          [package, external["receipt"], base_ids[OBSERVED]])
    original = graph.identity("historical-runner", "runner", "compiler-control sandbox and runner", PRODUCING,
                              [base_ids[path] for path in PROCEDURE])
    driver, opt = cell.rsplit("-", 1)
    opt = "-" + opt
    record = load(archive[prefix + "capture.json"])
    driver_path = lock["lookup"][driver]["driver"]
    strip = lock["tools"]["/usr/bin/strip"]
    tool_paths = {driver_path, strip, *(row["canonical"] for rows in effective.values() for row in rows)}
    tools = {}
    for guest in sorted(tool_paths):
        version, kind = version_name(guest, lock, driver)
        files = [installed[path] for path in {guest, *lock["runtime"][guest].values()}]
        files.extend([base_ids[key] for key in (OBSERVED, PACKAGES, PROFILE)])
        files.append(external["receipt"])
        tools[guest] = graph.identity("tool-" + digest(guest.encode()), kind, guest, lock["versions"][version], files)
    work = {}
    for name in ("caller.c", "callees.c"):
        path = prefix + "work/" + name
        work[name] = graph.add(path, archive[path], "source-c", [base_ids[CONTROL]])
    plan = graph.add(prefix + "plan.json", archive[prefix + "plan.json"], "invocation",
                     [external["receipt"], base_ids[CONTROL]])
    for index, row in enumerate(record["steps"]):
        stage = row["stage"]
        invocation = graph.add(prefix + stage + ".invocation.json", archive[prefix + stage + ".invocation.json"],
                               "invocation", [plan], index)
        stdout = graph.add(prefix + stage + ".stdout", archive[prefix + stage + ".stdout"], "stdout",
                           [invocation], index)
        stderr = graph.add(prefix + stage + ".stderr", archive[prefix + stage + ".stderr"], "stderr",
                           [invocation], index)
        incoming = [work[key] for key in row["inputs"]]
        actual_outer = load(archive[prefix + stage + ".invocation.json"])["argv"]
        require(actual_outer[0] == "bwrap" and actual_outer.count("--") == 1, "sandbox invocation differs")
        guest_argv = actual_outer[actual_outer.index("--") + 1:]
        steps = effective[stage]
        commands = []
        guest_outputs = []

        def produced(name, dependencies):
            path = prefix + "work/" + name
            work[name] = graph.add(path, archive[path], _work_role(name), [invocation, *dependencies], index)
            return work[name]

        if stage.startswith("compile-"):
            source, = row["inputs"]
            working = work[source]
            stem = source.removesuffix(".c")
            for child in steps:
                canonical = child["canonical"]
                argv = child["argv"]
                if child["role"] == "assemble":
                    outputs = [produced(stem + suffix, [working, stderr, installed[canonical]])
                               for suffix in (".o", ".lst")]
                else:
                    name = argv[argv.index("-o") + 1]
                    output = produced(name, [working, stderr, installed[canonical]])
                    outputs = [output]
                commands.append(_command(tools[canonical], argv, [working, installed[canonical]], outputs, stderr))
                if child["role"] != "assemble":
                    working = output
            tool = tools[driver_path]
        elif stage == "link":
            child = steps[-1]
            installed_link = []
            map_bytes = archive[prefix + "work/link.map"]
            link_loads = [line.removeprefix(b"LOAD ").decode("ascii") for line in map_bytes.splitlines()
                          if line.startswith(b"LOAD ")]
            require(all(name in link_loads for name in row["inputs"]), "missing linked object")
            for value in link_loads:
                if not value.startswith("/"):
                    require(value in row["inputs"], "unbound link-map input")
                    continue
                guest = link_input_path(value, lock)
                basename = value.rsplit("/", 1)[-1]
                locked_selection = lock["lookup"][driver]["link_inputs"].get(basename)
                require(locked_selection is None or locked_selection == guest, "link input selection differs")
                bound = graph.bind_link_input(value, guest, installed, link_faults)
                if bound is not None:
                    installed_link.append(bound)
            direct_inputs = _ordered([*incoming, *installed_link, base_ids[OBSERVED], external["receipt"]])
            outputs = [produced(name, [*direct_inputs, stderr, installed[child["canonical"]]])
                       for name in ("rich", "link.map")]
            for entry in steps[:-1]:
                argv = entry["argv"]
                explicit = {link_input_path(arg, lock) for arg in argv[1:] if arg.startswith("/")}
                wrapper_inputs = [*incoming, installed[entry["canonical"]],
                                  *(installed[path] for path in explicit if path in installed)]
                commands.append(_command(tools[entry["canonical"]], argv, wrapper_inputs, [], stderr))
            commands.append(_command(tools[child["canonical"]], child["argv"],
                                     [*direct_inputs, installed[child["canonical"]]], outputs, stderr))
            tool = tools[driver_path]
        elif stage == "strip":
            tool = tools[strip]
            incoming.append(installed[strip])
            guest_outputs = [produced("stripped", incoming)]
        else:
            name = stage.removeprefix("run-")
            tool = graph.identity("program-" + name, "program", name, graph.artifacts[work[name]]["sha256"],
                                  [work[name]])
        stage_outputs = [key for key, artifact in graph.artifacts.items()
                         if artifact["step"] == index and artifact["path"].startswith(prefix + "work/")]
        if tool == tools[driver_path]:
            incoming.append(installed[driver_path])
        commands[:0] = [
            _command(original, actual_outer, [plan, external["receipt"]], [stdout, stderr]),
            _command(tool, guest_argv, incoming, guest_outputs, invocation),
        ]
        result = graph.add(prefix + stage + ".result.json", archive[prefix + stage + ".result.json"], "result",
                           [invocation, stdout, stderr, *stage_outputs], index)
        graph.schema_step(stage, original, commands, invocation, result)
    require(work.keys() == record["files"].keys(), "observed work graph is incomplete")
    capture_raw = archive[prefix + "capture.json"]
    capture = graph.add(prefix + "capture.json", capture_raw, "capture-record",
                        [external["inventory"], external["receipt"], plan, *work.values(),
                         *(step["result"] for step in graph.steps)])
    attempt_id = "attempt-" + commitment(["measured-attempt-v1", BASE, cell, digest(capture_raw)])
    diagnostics = []
    for path, raw in sorted(archive.items()):
        if path == "inspection/summary.json" or path.startswith(f"inspection/{cell}/"):
            diagnostics.append(graph.add(path, raw, "comparison"))
    header = {"schemaVersion": 1, "provider": "call-pair-same-link-source-v1",
              "baseCommit": BASE, "registrationCommit": REGISTRATION, "registration": base_ids[REGISTRATION_PATH],
              "policySha256": POLICY, "profile": base_ids[CONTROL], "cell": cell, "attemptId": attempt_id,
              "variant": "measured", "captureRecord": capture, "expectedInventory": external["inventory"],
              "attemptStatus": "complete", "rich": work["rich"], "stripped": work["stripped"]}
    return graph, header, work, base_ids, external, signed, diagnostics
