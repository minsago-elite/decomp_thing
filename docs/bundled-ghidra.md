# Bundled, directly linked Ghidra

Ghidra is an application dependency, not a separately installed prerequisite.
The `ghidra-bridge` Java subproject compiles against the pinned Ghidra 12.1.3
release. Its worker initializes `GhidraApplicationLayout` and calls
`HeadlessAnalyzer` APIs directly. It never invokes `AnalyzeHeadless.main`, a
reflective entry point, `support/analyzeHeadless`, or a shell launcher.

## Build and distribution

```bash
./gradlew installDist
./gradlew verifyGhidraDistributionArchives
build/install/llm_bin_patch/bin/llm_bin_patch doctor --tools-only
```

The first build authenticates the official 569,445,154-byte
`ghidra_12.1.3_PUBLIC_20260817.zip` against SHA-256
`93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54`.
The archive is cached under
`$GRADLE_USER_HOME/caches/decomp-ghidra/` (normally `~/.gradle/caches/decomp-ghidra/`).
Subsequent builds recheck its size and digest. Offline builders may provision
that exact archive in the cache and use `./gradlew --offline installDist` after
the other Gradle dependencies have been cached. Runtime analysis never downloads
Ghidra or falls back to a workstation installation.

The distribution contains `libexec/ghidra/decomp-ghidra-bridge.jar` and the full
release under `libexec/ghidra/ghidra_12.1.3_PUBLIC/`, including processor specifications,
native decompiler binaries, `LICENSE`, `bom.json`, and third-party license files.
ZIP/TAR packages and Docker use this same bundle. Ghidra's own launchers remain
unmodified release contents for provenance; application analysis does not run them.
Ghidra timestamps are normalized together to avoid accidental SLEIGH recompilation
when a distribution copy would otherwise make sources newer than compiled languages.
POSIX packaging removes group/other write access (including release Windows
executables originally marked mode 0666) without changing any archive file bytes.

Installed applications resolve the bundle relative to their application JAR, not
the current directory or `GHIDRA_HOME`. Gradle `run` and tests set the internal
`decompengine.ghidra.bundle` JVM property to the staged development bundle. This is
not an external-install fallback. Missing files, unexpected tree members, changed
file digests or an incompatible version fail with a reinstall/rebuild diagnostic.
The checksum inventory detects distribution corruption; it is not a signed
provenance root or an oracle authority capability.

## Worker and evidence boundaries

The worker has its own JVM and Ghidra-only classpath, avoiding Ghidra dependency
collisions and process-global state in the coordinator or authenticated Kotlin
BOOT/LLVM workers. Direct linking does not mean loading hostile analysis into the
coordinator JVM. Reconstruction retains its existing wall-clock and descendant-RSS
monitor, termination and resumable exporter checks. A separate JVM and RSS sampling
alone are not a kernel sandbox or cgroup receipt.

### Export process-tree ownership

On Linux, the production platform, every export worker runs under
`libexec/decomp-export-supervisor`, a static helper built from
`src/main/c/decomp_export_supervisor.c`. The application authenticates it against
the size and SHA-256 recorded in its own JAR (`export-supervisor/`), opens it once,
verifies the bytes it read, copies them into a sealed memfd and executes that
snapshot, as it does the analysis I/O helper; a later write to the installed file
cannot change what runs. A missing or
mismatched supervisor fails the export before any worker starts, as does a Linux
host other than the qualified x86-64. The worker is
still the application JDK running the Ghidra-only classpath; the supervisor only
owns its process tree.

The supervisor makes itself a child subreaper, so descendants the worker orphans
are reparented to it, not to init. Before the launch permit it requires `/proc` to
be procfs whose `/proc/self` is the supervisor and whose `NStgid` lists exactly one
PID, so `/proc` belongs to its own PID namespace rather than an ancestor where the
same number may name it, and it requires pidfd signalling and `waitid` on a pidfd.
It starts the worker only after the parent's launch permit and signals only its own
children: procfs proposes PIDs whose parent is the supervisor, and each is signalled
through a pidfd only after a non-consuming `waitid` on that exact pidfd shows it is
the supervisor's own child. A child keeps its PID until the supervisor reaps it, so a PID reused by
another process, even within the same clock tick, is never signalled. Its standard input is the control channel: `T`
sends SIGTERM to its children, `K` kills them until none remain, and end of file
acts as `K`, so the tree cannot outlive the application. Once the worker exits,
leftovers receive SIGTERM and, after a grace of the export's termination grace
capped at 1 second, SIGKILL. Export cleanup sends `T`, then `K` once the grace
passes, and treats the tree as absent only when the supervisor exits with a status
below 128, which it does only when it has no children left. Any other outcome
quarantines later export launches. The supervisor passes the worker's exit code
through when it is below 100, reports 100 for a larger code and 101 when a signal
ended the worker. Only the worker's first termination counts, so a later child that
reuses its PID cannot replace it; stop and continue reports, such as those of a
child that called `PTRACE_TRACEME`, are ignored. If no children remain but the
worker's own termination was never observed, it exits 254, which proves nothing.

Hosts other than Linux cannot run the supervisor and keep a best-effort
retained-handle cleanup, which is not race-free and is outside the Linux
ownership guarantee. It is fail-safe: descendants seen by the resource monitor
are retained and signalled only after their PID and start instant are read
again, and a handle that fails that recheck is never signalled, keeps cleanup
unconfirmed and is named in the cleanup failure. Start instants have clock-tick (10 ms) resolution, so this fallback cannot
tell apart a PID reused within one tick. `processOwnership` in
`reports/ghidra_resource_usage.json` records which mode ran.

Patch decompilation, reconstruction, web reconstruction, doctor and the legacy
reconstruction pipeline use the bundled API worker. The old reflective adapter and
synthetic-on-missing-export fallback are removed. Real tests statically analyze
compiler-generated fixtures; they do not execute unknown challenge binaries.
An application-owned compiled script guard reports success only after every
requested exporter returns. Ghidra may log script/import errors without throwing
from `processLocal`; the worker therefore treats a missing guard completion as a
nonzero exit, even when a stale output from an earlier run already exists.

The worker also has one diagnostic-only operation, `analyze-entry-census-v1`, used
by `ghidra-entry-census-diagnostic` for the cc1 analyzer-variant census
([details](gcc-analysis-variants.md)). It shares the verified bundle and fixed
worker command, runs two fixed script names around analysis instead of an
exporter, never sets the export guard's completion, and succeeds only when the
run itself published a census. It is not a production analysis route.

`gcc-engine-plan` authenticates the bundled release against an explicit original
`--ghidra-archive` provenance input; `--ghidra-home` is no longer accepted. The
archive input proves bytes and is not a separate runtime installation. This
diagnostic remains non-authoritative. Existing frozen A10 contained-launch
contracts still describe their historical authenticated launcher; migrating those
contracts and proving their new contained direct-API runtime is tracked in #235.
The [versioned bundled-runtime definition](gcc-bundled-runtime-contract-v2.md)
now binds the direct-API command and ordered classpath without reinterpreting
those historical receipts. It remains non-authoritative. The live BOOT controller
separately authenticates and retains the complete root-owned executable bundle
against the [independent deployment reference](gcc-bundled-ghidra-deployment-reference.md)
shipped beside the application JAR, alongside the unchanged isolated BOOT
classpath capability. Its fresh-only BOOT/absence lifecycle does not yet authorize
START, run Ghidra, accept exports or qualify resumed analysis. The executable
bundle remains outside the bounded noexec output lease; trusted deployment is
required, with no automatic application-side privilege escalation or separate
Ghidra installation. This does not close #235 or A10/A13.
