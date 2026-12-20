# Authored compiler controls

The profiles for [#2136](https://github.com/minsago-elite/decomp_thing/issues/2136)
use the two C inputs from the [published development control](https://github.com/minsago-elite/decomp_thing/issues/2124#issuecomment-7888194925).
The source hashes, caller, targets and four planned settings are in
[control.json](control.json). The [toolchain recipe](../toolchain/README.md)
specifies the signed Debian inputs, offline installation, tool identities and
Linux x86-64 prerequisites. Install the Python dependencies in
[requirements/oracle-generation.txt](../../../../requirements/oracle-generation.txt)
before running either the bounded tests or the real controls.

## Reproduce the controls

Run from the repository root. Keep the state directory private and the replay
roots under exclusive control during use. Acquisition is the only networked
command. Verify and replay the inputs in separate network namespaces. Two
fresh roots bind the measured environment and the clean rebuild independently.
The capture-off comparison uses a fresh workspace on the measured root.

```sh
mkdir -p build/tmp build/cache build/compiler-controls
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1 GH_PAGER=cat PAGER=cat
state=build/compiler-controls

python3 -B -m oracle.call_pairs.toolchain acquire "$state/inputs" \
  > "$state/acquisition.log" 2>&1
unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain verify "$state/inputs" \
  > "$state/offline-inputs.log" 2>&1
for copy in acceptance-measured acceptance-rebuild; do
  unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain replay \
    "$state/inputs" "$state/root-$copy" "$state/receipt-$copy.json" \
    > "$state/replay-$copy.log" 2>&1 || exit
done
diff -qr --no-dereference "$state/root-acceptance-measured" "$state/root-acceptance-rebuild" \
  > "$state/acceptance-root-comparison.log" 2>&1

unshare -Urn -- python3 -B -m oracle.call_pairs.compiler_controls run "$state/acceptance" \
  "$state/root-acceptance-measured" "$state/receipt-acceptance-measured.json" \
  "$state/root-acceptance-rebuild" "$state/receipt-acceptance-rebuild.json" \
  > "$state/acceptance.log" 2>&1
```

Require successful acquisition, input verification, both replays and the root
comparison before running the matrix. Each sandbox dispatch checks the
committed root manifest and the local receipt immediately before bubblewrap.
The guest has the existing read-only toolchain and private mounts, with a
single attempt directory bound at `/work`. Each C input is staged and hashed
before use. The runner retains the planned and actual commands, driver
verbose traces, exit statuses, timestamps, CPU usage and child peak RSS in
the attempt ledger. File and log writes are capped at 16 MiB per file, each
guest process at 30 CPU seconds and each dispatch at 45 wall seconds. The
caps apply to these small authored controls.

Each cell has one capture-on measured attempt, one capture-off comparison
and one capture-on rebuild in the separate root. The measured and rebuild
invocations use `-save-temps=obj`, a GNU assembler listing written during
object production and a BFD link map. The comparison omits these three
capture options. The runner checks actual GNU assembler and BFD commands
from the driver traces, including GCC's `collect2` trace. Only the measured
artifacts supply call evidence. Each variant runs the rich executable and
the locked strip tool's derivative inside bubblewrap.

A run directory must be new. The runner preserves failed or withheld rows
and returns status 1 when the audit withholds any fixture conclusion. Keep
failed attempts. The registration allows one documented infrastructure
retry before any compilation output. This runner makes no automatic retry.
Keep troubleshooting in a separately named directory and retain the
original attempt. A separate inspection reads the retained artifacts without
compiling or executing either binary:

```sh
unshare -Urn -- python3 -B -m oracle.call_pairs.compiler_controls audit "$state/acceptance" \
  "$state/root-acceptance-measured" "$state/receipt-acceptance-measured.json" \
  "$state/root-acceptance-rebuild" "$state/receipt-acceptance-rebuild.json" \
  --inspection "$state/acceptance-audit" > "$state/acceptance-audit.log" 2>&1
```

Use a fresh sibling inspection directory for each audit. Keep the original
run, roots and receipts together. The compiler worker never mounts the
inspection outputs or trace records. Audit each run with the revision that
captured it. The [original controls](https://github.com/minsago-elite/decomp_thing/commit/dfdde19c95351c97f759b31a4c28ffed471c2dd7)
recorded both the inherited and workspace working directories. New attempts
specify only `--chdir /work`. The audit requires exact command equality, so
retain the original records unchanged.

In `cell.json`, an attempt with `status: unavailable` gives a reason why
inspection could not finish. A cell with `fixture_conclusion: withheld`
lists its `withheld_reasons`. That can happen even with three inspected
attempts, for example when their loaded bytes differ. Both conditions can
produce exit status 1. Read the individual records to tell them apart.

## Evidence and limitations

The inspection checks the hashed producer and consumer records, symbol and
section placement in BFD's map, the GAS listing against the actual assembly,
object relocations, and the independently decoded whole calls against final
executable load bytes. GNU objdump supplies the instruction boundaries.
The verifier checks its bytes against ELF section data and independently
computes the linked target from the signed displacement and the decoded
successor. pyelftools reads the original ELF symbols, relocations and DWARF
5 DIEs. GNU readelf output is retained as a cross-check. The repository's
ELF reader supplies program-header, allocated-section and load identities.

The two optimized calls require direct children of the concrete caller
DIE, valid typed coordinates and a direct call-origin reference. A caller
unit's external declaration is checked against the exact object relocation,
the linked global symbol and the unique concrete target DIE. Uniqueness is
checked separately within each coordinate kind before targets are compared.
The next decoded instruction gives the candidate return boundary. Its
association requires a unique typed debug record. Unsupported and missing
records stay visible in the ledger. A completed DWARF census with no matching
record reports `missing typed call-site record`. A failed census retains its
`dwarf_error` and gives each affected call a `DWARF inspection unavailable`
reason. The measured attempt remains unavailable and the cell is withheld
even at `-O0` when both image comparisons match. The audit retains those
comparisons and the machine calls on a reader or I/O failure. A completed
empty census can still give the unoptimized diagnostic result. Neither
outcome establishes any negative.

The development regression suite exercises authored DWARF records and the
actual audit entry. It checks retained signed release and index, required
fingerprints, and runtime summaries against the registration and observation
read for capture. The audit checks the consistency of these local records.
It cannot independently attest to command output or producer custody.
The capture comparison checks effective assembler and linker arguments
and identities. It does not compare every compiler subprocess argument.

The twin comparison checks program-header geometry, executable loads,
allocated sections, BSS size, build IDs and bytes in every file-backed
load. It normalizes only the ELF64 header fields for the on-disk section
table location, count and name-table index. Capture-on/off reports include
the full loaded comparison and a second comparison that masks only the
checked 20-byte GNU build ID descriptor. A build ID change is a real
loaded-byte difference. A cell with that difference retains its verified
local call associations and withholds the fixture conclusion. Rebuilds
also compare complete artifact identities.

The signed Debian release authenticates package inputs. The local receipts
and recorded hashes bind this replay and aid independent inspection.
[#1726](https://github.com/minsago-elite/decomp_thing/issues/1726) still
requires reviewed source authority, the complete retained source census
and outcomes, and independently replayed commitments to the exact source
and paired artifact. Confirmatory use requires the reviewed source
contract and independently witnessed oracle custody under
[cpe-v1](../../../../docs/decisions/call-pair-evaluation-v1.md).
These attestations are recorded as unavailable. Agreement and debug
coverage flags confer zero negative coverage. The ledger retains unproved
calls at either optimization level. Reference authority, admission and
production scoring capability require separate review and verification.

## Bounded offline tests

Use Python 3.12, GNU binutils and the installed generation requirements.
Host checks used CPython 3.12.13 and 3.14.11, pyelftools 0.33, and GNU objdump
and readelf 2.47.0. These host tools are distinct from the locked guest tools.
No namespaces, package acquisition or real compiler profiles are needed. The tests exercise authored coordinate,
provenance, loaded-image and tool-selection cases.

```sh
python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_compiler_controls.py' -v
python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_compiler_controls.py' -v
python3 -B scripts/check-generic-leakage.py --json
git diff --check dfdde19c95351c97f759b31a4c28ffed471c2dd7
git diff --check
```
