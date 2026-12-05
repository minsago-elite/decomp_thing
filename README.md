# decomp_engine

LLM-assisted binary-to-C reconstruction tooling for Linux x86-64 ELF binaries.

## ACP setup (default)

ACP v1 is the standard agent path. Build the distribution, copy
[`config/acp-v1.example.json`](config/acp-v1.example.json) to a private mode-`0600` absolute path, and replace every
zero digest with a value measured during trusted provisioning. The credential-free template fixes the ordered agent
argv, disables parent-environment inheritance, and bounds protocol, filesystem, process, memory, CPU, file, and
runtime-closure use. Optional secret provenance is configured explicitly as described in the complete procedure at
[docs/acp-v1-client.md](docs/acp-v1-client.md#operator-provisioning-and-preflight).
Those bindings forward non-provider agent secrets; they do not provision provider connectivity. Provider credentials
remain outside the agent under the [broker ownership boundary](docs/acp-v1-client.md#provider-credentials-and-current-availability).

```bash
./gradlew installDist
install -m 600 config/acp-v1.example.json /absolute/private/path/acp-v1.json
# Provision the pinned local agent, runtime closure, helper, and tool digests first.
export ACP_CONFIG_FILE=/absolute/private/path/acp-v1.json
build/install/llm_bin_patch/bin/llm_bin_patch doctor --workflow all --output ./output
```

Full `doctor` loads the same strict `AcpHarnessFactory` selection used by workflows, launches the production sandbox,
negotiates stable ACP v1 and all configured plus selected-workflow capabilities, and proves process-tree cleanup. It
does not create a session or send a model prompt. `doctor --tools-only` is explicitly agent-free and does not read or
resolve ACP configuration. The deprecated direct `GET /models` probe exists only behind exact
`--harness legacy-openai` opt-in.

Doctor's `--profile generated-c-make-v1|generated-c-ninja-v1` selects the compiler
and build-tool diagnostics and works with tools-only mode. The default Make
profile probes its configured `cc`; see
[profile-selected diagnostics](docs/profiled-doctor-diagnostics.md) for API use
and verification limits.

### Docker qualification profile

Host-native execution under a dedicated service UID is the primary supported ACP deployment. Compose exposes an
explicit `acp-host` qualification profile for hosts that deliberately provide that same trust boundary. Copy
`.env.example` to a private `.env`, fill in absolute paths, and run the real initialize preflight:

```bash
mkdir -p input output
cp .env.example .env
chmod 600 .env
# Edit .env and finish config/acp-v1.example.json provisioning as documented.
docker compose --profile acp-host build llm-bin-patch binary-runner-acp
docker compose --profile acp-host run --rm --no-deps llm-bin-patch \
  doctor --workflow all --output /output
```

This profile is qualified only when the container runs as the dedicated, uncompromised host service UID and can see
that UID's live user-systemd bus, host PIDs, and cgroup-v2 hierarchy. The user bus and `/sys/fs/cgroup` are mounted
read-only. `userns_mode: host` deliberately disables Docker UID remapping for these two non-root services so the numeric
UID, user bus owner, and private runner volume share one honest host identity. The application has a read-only root,
drops every capability, sets `no-new-privileges`, uses no `SYS_ADMIN`, privileged mode, or seccomp bypass, and has
`network_mode: none`. Consequently the ACP agent must be a locally runnable, network-free native executable with an
explicitly mounted runtime closure. Remote or provider-backed agents do not work in the production outer-agent
namespace today. Rootless or remapped daemons may reject this host-namespace requirement. If user
`systemd-run --scope`, cgroup inspection, nested unprivileged user namespaces, or the Docker runtime's default seccomp
policy cannot satisfy the production boundary, `doctor` fails and that host is unqualified; do not weaken the profile
to make it pass.

The container includes JDK 21, headless Ghidra, GCC, Make, binutils, sanitizers, bubblewrap, Python, and a pinned angr
installation. Input files are mounted read-only from `./input`; generated artifacts are written to `/output`.
Analyzed binaries run in the separate `binary-runner`, which receives no agent or provider credentials, has no network,
a read-only root, no Linux capabilities, read-only input/output mounts, and only a narrow writable request volume. The
ACP profile uses its own `binary-runner-acp` and control volume built with the exact same dedicated UID/GID as the ACP
application; the deprecated legacy profile retains the separate local-UID runner.

Run the complete pinned c-vul acceptance flow deterministically and without credentials from a clean checkout:

```bash
git submodule update --init --recursive
scripts/validate-mvp-docker.sh benchmarks/fixtures/mvp-c-vul/fake-provider.env
```

The checked fake provider is an explicit, deprecated `legacy-openai` MVP fixture, not reusable reconstruction logic,
an ACP agent, or evidence of model quality. The script requires exact `ACP_HARNESS=legacy-openai`; the fixture is
non-root, read-only, reachable only on an internal Compose network, accepts a bounded request body, and returns exactly
the two fixture responses needed to exercise reconstruction and repair. The application and isolated binary-runner
services still receive no fixture source. This acceptance fixture has not yet migrated to ACP. The same script can use
a real OpenAI-compatible endpoint only through the explicit deprecated profile:

```bash
git submodule update --init --recursive
cp .env.legacy-openai.example .env.legacy-openai
# Keep this file private and edit the deprecated provider settings.
chmod 600 .env.legacy-openai
# Edit .env.legacy-openai, then:
scripts/validate-mvp-docker.sh .env.legacy-openai
```

The script uses the no-network, read-only `fixture-builder` profile with a bounded temporary filesystem to compile only `01_out_of_bounds_write.c` with pinned Clang flags into an isolated `binary_01` input directory. Fixture source is mounted read-only only in that builder and is absent from both runtime services. The script then runs `llm_bin_patch patch` through Compose and checks original CWE-787 evidence, isolated execution guarantees, exact `[03] Alexandria Stone` behavior, hashes, logs, secret redaction, and stable output layout. Successful runs contain `decompile/decompiled.c`, `patched_c/patched.c`, `patched_binary/patched_binary`, `evidence/`, `logs/`, and `summary/SUMMARY.md`; failed runs keep available evidence but never publish the final binary.

## Ten vulnerability cases

The patch command also accepts `--case 01` through `--case 10` (or the matching
`CWE-...` identifier) for the pinned C vulnerability corpus. The default remains
CWE-787. For example, `llm_bin_patch patch binary_10 --output output --case 10`
uses a literal-message repair contract and a harmless command-interpretation
probe. Other cases use the appropriate ASan, UBSan, leak, or compiler diagnostic
checks, with explicit safe behavior where the original execution is undefined.
Clang and LLVM source-mapping tools are required for the supplemental checks;
unsupported tools or isolation boundaries fail validation. Approval and
authenticated ACP release requirements still apply.

See [the ten-case qualification contracts](docs/c-vul-qualification.md) for
expected outcomes and limitations. Authored-reference and workflow control tests
do not establish live model reconstruction quality or all-input equivalence.

## Browser GUI

Building the application now also builds its embedded Preact UI. Use the pinned
Node/npm toolchain in [frontend/README.md](frontend/README.md), or pass
`-PfrontendNodeHome=/absolute/path/to/node-v24.20.0-linux-x64` to Gradle. Node is
not needed to run the installed application.

Start the local workbench and open `http://127.0.0.1:8000`:

```bash
./gradlew installDist
build/install/llm_bin_patch/bin/llm_bin_patch web
```

On supported Linux hosts, `installDist` also builds and verifies the production ACP sandbox gate helper at
`build/install/llm_bin_patch/libexec/decomp-acp-gate-helper`, with its content digest beside it. A static libc-capable
`/usr/bin/cc` is required; use `-PacpGateHelperCompiler=/absolute/path/to/cc` only when provisioning an explicit
alternative compiler. ACP configuration must pin the final installed helper and its final runtime manifest as
described in [docs/acp-v1-client.md](docs/acp-v1-client.md#production-gate-helper-artifact).

The GUI provides persistent ELF uploads, recent-job navigation, metadata inspection, background automatic exploration, archival source-tree reconstruction, live status refresh, source browsing, coverage and confidence evidence, repair history, and verified archive downloads. Uploaded binaries are only executed after selecting **Start automatic exploration**, using the same mandatory sandbox as the CLI. Job data defaults to `.decomp_engine/jobs`; change it with `--data-dir`.

For a non-Docker angr installation, set `ANGR_PYTHON` to the Python executable that can import angr before starting the GUI.

An embedded SPA preview is available with `web --ui spa`. It uploads binaries and browses jobs, attempts and runtime
status, but does not yet start workflows; the default remains the existing workbench. Data directories with a
dot-prefixed component, including the default `.decomp_engine/jobs`, are supported by current builds: Ghidra itself
rejects such project paths, so on Linux the bundled worker opens the same job-owned project through its working
directory instead; elsewhere, or when that route is unavailable, the job is refused before Ghidra starts with an
actionable message. Distributions built before that change still fail; see
[#1785](https://github.com/minsago-elite/decomp_thing/issues/1785) and the guide's troubleshooting table. See the
[workbench user guide](docs/workbench-user-guide.md) for launch, sessions, the end-to-end legacy walkthrough, data,
support information and Git, and [packaging and preview usage](docs/web-packaging.md) for building it.

Ghidra 12.1.3 is a hash-locked, bundled dependency. `installDist`, ZIP/TAR distributions and Docker include its Java libraries, processor data, native decompiler and licenses. An application-owned JVM worker links directly to the Ghidra APIs; no separate Ghidra installation, `GHIDRA_HOME`, or runtime download is used. The first build downloads the pinned 569 MB archive into the Gradle cache. See [bundled Ghidra](docs/bundled-ghidra.md) for offline builds and verification.

## Archival source-tree reconstruction

Generate a buildable multi-file project and deterministic ZIP bundle with Ghidra evidence and optional bounded LLM reconstruction:

```bash
export ACP_CONFIG_FILE=/absolute/private/path/acp-v1.json
llm_bin_patch reconstruct ./input/program --output ./output/program-source
```

Functions are assigned to deterministic modules before any LLM request. Each request may replace only its planned C file and is bounded by `--max-context-chars`. A module is accepted only when every owned function has attributable provenance and a non-placeholder definition using portable types. Failed, partial, and oversized results remain explicitly unresolved.

Pass `--evidence-only` to build a diagnostic inventory while retaining the complete recovered model and module ownership in the archive. Raw type names, prototypes, and initializer displays remain evidence rather than guessed C declarations. The diagnostic executable reports unresolved implementations and does not invoke a recovered entry point. A successful build does not accept implementations or establish recovered ABI or behavior.

For web reconstruction, set `WEB_RECONSTRUCTION_MODE=evidence-only` to select the same diagnostic policy.

The output includes `source-tree/` for normal editing, `source-tree.zip` for archival, and `reconstruction.json` for automation. The tree contains shared types, module headers and implementations, a parallel incremental Makefile, the whole-program recovery model, module ownership plan, unresolved entities, per-module prompt budget, prompt hash, acceptance decision, source hash, confidence limitations, tool versions, and build logs. Checkpoints are reused only when their recorded source hash still matches, so an interrupted run preserves accepted module bytes. `ARCHIVE_MANIFEST.sha256` verifies the archive payload.

When the same output directory is used with another input binary, its analysis, source tree, archive, progress snapshot, run history, and compiler feedback are preserved under `input-cache/<input-sha256>/` and restored when that input is selected again. Existing output is migrated without replacing its input-bound checkpoints. Full run histories are bounded, redacted observations tied to the analyzed input and profile; they do not grant acceptance authority. Inspect them without rerunning a workflow:

```bash
llm_bin_patch runs list ./output/program-source
llm_bin_patch runs replay ./output/program-source [run-id]
llm_bin_patch runs follow ./output/program-source [run-id]
```

## Development

`./gradlew` keeps Gradle, in-process Kotlin compiler and native compiler temporary
files under `.gradle/tmp` instead of `/tmp`; see
[docs/ci.md](docs/ci.md#build-tool-temporary-files). `./gradlew` requires `JAVA_HOME`
(or `java` on `PATH`) to be Java 21.

The required LLVM lanes validate the checked source/build/artifact manifest and
recompute both complete ELF files plus their exact twin-equivalence commitments
through the Kotlin/JVM `verifyLlvmOracleArtifacts` gate. The fixed command takes
no arguments and reads only an absolute `LLVM_ORACLE_ARTIFACT_ROOT` containing
the authenticated release layout:

```bash
LLVM_ORACLE_ARTIFACT_ROOT=/absolute/path/to/llvm-oracle-release \
  ./gradlew --no-daemon verifyLlvmOracleArtifacts
```

This gate authenticates one manifest boundary; it does not build LLVM, validate
a fresh container identity, generate downstream truth, score a reconstruction,
or authorize a Kotlin-only release by itself. The retained Python LLVM manifest
verifier is non-authoritative migration compatibility.

The required LLVM lane now regenerates the historical LLVM function-recovery
oracle v1 bytes through the bounded Kotlin/JVM
`generateLlvmFunctionRecoveryOracle` task. It accepts only the raw manifest,
reviewed exclusions, artifact root, and an absent output path, and the checked
rich/stripped pair has exact byte parity with the frozen oracle. The retained
Python entrypoint is non-authoritative differential/unit compatibility and its
output does not feed the required workflow or a Kotlin-only release. See
[docs/llvm-function-oracle-kotlin-generation.md](docs/llvm-function-oracle-kotlin-generation.md).

The required LLVM push/pull-request lane admits the checked Clang behavior
corpus, its complete 48-case report, and the 16-case diagnostic ownership
matrix through the Kotlin/JVM `verifyLlvmBehaviorReferenceEvidence` gate. That
gate also binds the behavior executable to the manifest's stripped artifact;
it exposes only authenticated immutable reference identities. It does not run
Clang, replay the historical sandbox, compare a reconstruction, score behavior,
or authorize a release. The retained Python offline checker is a compatibility
cross-check and is not authority for this admission.

Initialize the pinned vulnerability fixture after cloning:

```bash
git submodule update --init --recursive
```

Run the full local CI suite:

```bash
scripts/ci.sh
```

Run the opt-in real-Ghidra adapter tests using the bundle built by Gradle:

```bash
RUN_REAL_GHIDRA=true RUN_REAL_GHIDRA_CALL_SITES=true ./gradlew test \
  --tests 'decompengine.mvp.GhidraDecompilerTest' \
  --tests 'decompengine.project.GhidraProgramModelExporterTest' \
  --tests 'decompengine.project.RecoveredCallSitesTest'
```

This executes the Kotlin/JVM test suite. Project planning and progress are tracked in [GitHub milestones](https://github.com/minsago-elite/decomp_thing/milestones) and [issues](https://github.com/minsago-elite/decomp_thing/issues). `ROADMAP.md` is deprecated and retained only as a migration pointer.

Trace-guided repair iterates over compile and behavior failures while retaining every regression input in `repair_history.json`:

```bash
llm_bin_patch repair ./original ./generated-project --max-iterations 5 --explore
```

Inspect durable repair history after reconnecting without starting another repair:

```bash
llm_bin_patch repair-history ./generated-project
```

This read-only command distinguishes published, provisional and fully accepted
recorded revisions, restoration failure/recovery and unavailable history. It
withholds prompts, source bodies and peer text. Each page contains at most 20
finalized attempts and runs, plus a pending attempt on the latest page. Older and
newer navigation prints the options to reuse with the same project directory:

```bash
llm_bin_patch repair-history ./generated-project --page 2 --graph <recorded-graph-sha256>
llm_bin_patch repair-history ./generated-project --case-page 2 --graph <recorded-graph-sha256>
```

Continued pages require the graph identity printed by the first read and refuse a
changed history. Case pages expose at most 20 public references per attempt, bound
to that attempt's retained corpus; private case IDs, arguments and stdin stay
withheld. The default legacy web history provides equivalent bounded navigation
and checked evidence links. Recorded metadata does not revalidate current source
or execution, and the CLI does not independently read or verify receipt contents.

With `--explore`, all automatically generated L4 inputs become persisted L3 regression cases and are re-run after every repair attempt.

Automatic exploration combines bounded symbolic argv/stdin execution, static string hints, and mutations. It writes generated cases, observed output signatures, exploration diagnostics, and an evidence-bounded confidence score to `exploration.json`:

```bash
llm_bin_patch explore ./binary --reports ./reports
```

See [docs/ci.md](docs/ci.md) for CI/CD requirements, GitHub Actions usage, and downstream validation guidance.
