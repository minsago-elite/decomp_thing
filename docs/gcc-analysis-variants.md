# Diagnostic cc1 analyzer comparisons

The manual `GCC oracle model` operation `cc1-analysis-throughput` measures
diagnostic analyzer variants. It does not select a production analyzer profile,
produce a decompiled program model, or satisfy the full-export
30-minute/16-GiB qualification.

Each variant runs through the same isolated bundled Java-API worker as production
analysis. The installed application command `ghidra-entry-census-diagnostic`
verifies the bundled Ghidra checksum inventory, then starts
`BundledGhidraWorker` in its own JVM with the shared fixed worker command and the
diagnostic operation `analyze-entry-census-v1`. That operation calls
`HeadlessAnalyzer` directly with two fixed script names, `DisableAnalyzers.java`
before analysis and `FunctionCensus.java` after it; it runs no exporter and does
not use or set the export guard. Ghidra's `support/analyzeHeadless` launcher, an
external installation and `GHIDRA_HOME` do not participate, and the launcher
clears `GHIDRA_HOME`, `GHIDRA_INSTALL_DIR`, `CLASSPATH` and inherited JVM option
variables from the worker's environment. The analysis thread count
(`--analysis-threads 4`) and the worker's wall-clock bound
(`--timeout-minutes 170`, inside the unchanged 180-minute job limit) are explicit
arguments.

Ghidra logs a failed script without throwing, and two captures may be given the
same destination. The census script therefore writes only to a fresh path in a
staging directory private to its invocation, beside the destination. The worker
alone publishes that staged file, with an atomic hard link that never replaces an
existing destination. It exits 0 only when its own staged census was published,
73 when the destination already holds another publication (before or after
analysis), and 1 for every other failure.

The launcher creates that staging directory, and removing it is best-effort: it
can delete only what this diagnostic created. Removal happens solely after the
worker exited by itself having published (0) or conflicted (73). It never lists
or recurses into the directory. It checks that the path is still the very
directory it created, so a symbolic link or replacement is never followed. A
file is unlinked only when it is provably this run's own: after a publication the
staged name and the destination are one file (the worker's hard link), so the
staged name is removed only if it is a regular file with the destination's
device and inode; after a conflict nothing is unlinked by name. The launcher then
deletes the directory itself, which fails harmlessly if anything is inside. A
capture that completed its census but lost the publication therefore keeps its
staged census, and the path is printed. After a timeout (124), a
worker that could not start, an interrupted launcher or any other worker exit,
the directory is left in place and its path is printed (`staging retained at
...`); there is no shutdown-hook cleanup. A leftover in an ephemeral runner
workspace is harmless and is never read as a census. The launcher does not judge
the destination: a census that already exists is the worker's conflict (73)
however early another capture published it, never a usage error (2).

Each variant now retains `function-census.json` beside `headless.log` (the
worker's combined output) and `capture-identity.txt`, which records the source
revision, the variant, and the SHA-256 of the analyzed stripped cc1 and of the
census. The census
contains every discovered function entry, sorted as unsigned 64-bit addresses,
the input SHA-256, image base, language/compiler selection, and the exact disabled
analyzers. Its entry digest is SHA-256 over canonical `0x...` addresses, each
followed by a newline. The capture refuses duplicate entries, more than one
million entries, more than 32 MiB of output, missing input identity, a cancelled
capture, or an existing output. Publication exposes only the complete file.

Analyzer selection validates the complete request before changing any option and
checks effective boolean values. `Decompiler Switch Analysis - One Time` is a
timing-table label, not a selectable option. The `no-switch` variants select only
the real `Decompiler Switch Analysis` option. The post-analysis census independently
checks each requested option; a script error cannot produce a successful census.

The dependent hosted comparison job downloads all five same-run censuses and works
in two steps. The first needs only the censuses, the checked-in manifest and the
Python standard library: it reports the complete added/removed entry lists for
every variant as `entry-comparison.json` (`inputVerification:
manifest-metadata-only`) and uploads it with `replay-sha256.txt` as artifact
`cc1-analysis-entry-comparison-<run id>` before anything else runs. A missing cc1
cache or a failed dependency installation therefore cannot leave five valid
censuses without their delta report.

The second step keeps its authentication and bounds unchanged. It requires the
manifest-keyed cc1 cache, authenticates both cc1 ELF twins and their manifest
dependencies, and writes the annotated `entry-comparison-physical.json` with
`physical-replay-sha256.txt` (the twins' and that report's SHA-256) as artifact
`cc1-analysis-physical-reference-<run id>`. A cache miss fails this step and the
job, as before. It examines all defined
ELF `STT_FUNC` symbols and emitted DWARF subprogram starts in the authenticated rich
ELF, using the existing generic DWARF entry/range rules. The report preserves all
raw physical starts, their symbol/DWARF origins, and scan/omission counts with
explicit bounds. It annotates which added/removed entries occur in that raw
physical population. There are no name-based or policy exclusions.

Every census entry remains in its raw population and applicable added/removed
list, including addresses outside executable ranges. Each population and delta
also has an `entryClassification`: an `executableCount`, complete
`nonExecutableEntries` list, and complete `unknownEntries` list. These three
categories partition the raw population. Classification uses the manifest's
`PT_LOAD` virtual memory extents (`p_memsz`), not an assumption of file-backed
instruction bytes. An address covered by exactly one load is executable or
non-executable according to `PF_X`; unmapped addresses and overlapping loads
remain unknown. Neither non-executable nor unknown entries receive physical
reference membership annotations or accuracy credit. No external-function or
synthetic-function identity is inferred from these addresses.

These raw physical facts are **not a reviewed source-function oracle**. The report
always records `reviewedAccuracy.status: unavailable`, `releaseEligible: false`,
and `productionProfileSelected: false`. Compiler-generated physical starts remain
included. A full reviewed cc1 oracle, production structural admission, decompilation
quality, ownership, resource receipts and fresh/resumed equivalence remain required
before choosing a throughput profile.

## Replaying a hosted capture

`replay-sha256.txt` lists, in `sha256sum` format and with repository-relative
paths, the five census snapshots, the manifest and the census-only report of a
run. The report is a deterministic function of those bytes, so an independent
replay regenerates it and checks every digest. From a checkout of the captured
source revision (recorded in each `capture-identity.txt`), with `RUN` set to the
run id:

```bash
gh run download "$RUN" --dir build/analysis-censuses
mkdir -p build/analysis-comparison/tmp
args=()
for variant in no-switch no-call-convention no-switch-no-call-convention lean; do
  args+=(--variant "$variant=build/analysis-censuses/cc1-analysis-$variant-$RUN/function-census.json")
done
TMPDIR="$PWD/build/analysis-comparison/tmp" python3 -B scripts/compare-gcc-analysis-variants.py \
  --baseline "build/analysis-censuses/cc1-analysis-baseline-$RUN/function-census.json" \
  "${args[@]}" --output build/analysis-comparison/entry-comparison.json
sha256sum --check --strict "build/analysis-censuses/cc1-analysis-entry-comparison-$RUN/replay-sha256.txt"
cmp build/analysis-comparison/entry-comparison.json \
  "build/analysis-censuses/cc1-analysis-entry-comparison-$RUN/entry-comparison.json"
```

`sha256sum --check` passes only when the downloaded censuses, the checked-out
manifest and the locally regenerated report all match the hosted run; `cmp`
confirms the regenerated report equals the uploaded one. This step needs no ELF
artifacts and no third-party Python packages. To replay the physical annotation as
well, add `--rich-artifact` and `--stripped-artifact` with the two cc1 twins named
in `physical-replay-sha256.txt` and a different `--output`, as described below.

## Offline replay

Retain each downloaded census in a separate directory and run:

```bash
mkdir -p build/analysis-comparison/tmp
TMPDIR="$PWD/build/analysis-comparison/tmp" python3 -B scripts/compare-gcc-analysis-variants.py \
  --baseline build/censuses/baseline/function-census.json \
  --variant no-switch=build/censuses/no-switch/function-census.json \
  --rich-artifact input/gcc-cc1.full \
  --stripped-artifact input/gcc-cc1.stripped \
  --output build/analysis-comparison/entry-comparison.json
```

Install the exact `requirements/oracle-generation.txt` dependencies for the raw
ELF/DWARF comparison. If both artifact arguments are omitted, only census deltas
and checked manifest metadata are compared; the result explicitly says
`inputVerification: manifest-metadata-only` and supplies no physical reference.
Every report retains the byte length and SHA-256 of the exact census/manifest
snapshots read. Crossed inputs, bases, language/compiler selections, option sets,
unsorted or duplicate addresses, and mismatched counts/digests are refused.
Out-of-executable entries are retained and classified, not rejected or removed.
Replaying unchanged bytes is deterministic. Existing output is never overwritten.

The five captures from run
[40206482749](https://github.com/minsago-elite/decomp_thing/actions/runs/40206482749)
at `d5cd6a7148bb57dbc276cf5d460c62518471cb43` exposed the need for this distinction:
baseline/no-call-convention contain 50,856 entries, including 296 outside all
manifest loads; no-switch/combined contain 50,879, adding 23 executable entries.
Lean also has 50,879 entries, but adds 24 executable entries and removes unknown
entry `0x2de5208`. A count alone would conceal that difference. The captures and
their original digests remain unchanged when replayed with classification.
Their diagnostic auto-analysis timings are not full-export resource receipts;
reviewed accuracy and the original 1,800-second/16-GiB qualification remain
unavailable from this evidence.

That run predates the bundled-worker route: its censuses came from the lane's
earlier `support/analyzeHeadless` invocation, with different JVM launch options.
It shows why complete entry lists are needed and does not qualify the current
capture path. A fresh five-variant hosted capture on the integrated head, with an
independent replay as above, is still required.

## Historical evidence limitation

Run [39873334124](https://github.com/minsago-elite/decomp_thing/actions/runs/39873334124)
retained only `headless.log`, not actual entry lists or Ghidra projects. The
baseline artifact `12468651145` has SHA-256
`e023680a837631569e24203d83f5bf162832e6f71b6b3b2e8aea736b36345d64`;
the no-switch artifact `12467812967` has SHA-256
`3ca31e3c2409478a1c39c021475f3cf9a5378fdc3366dca1cad92b7f341e4b23`.
Both downloaded ZIP digests match GitHub metadata. Their 50,856/50,879 counts and
differing entry hashes establish that the populations differ, but cannot identify
which entries changed or whether any added start is correct. The no-switch log
also explicitly reports that the `- One Time` option was not found, followed by
the old script's incorrect `disabled` line. Fresh censuses are required; the
missing historical entry lists cannot be reconstructed from those hashes.
