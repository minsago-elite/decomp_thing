# Authored capture comparison

[Issue #2158](https://github.com/minsago-elite/decomp_thing/issues/2158)
tests literal capture-on versus capture-off equality for the four authored
settings. [PLAN.md](PLAN.md) fixes the commands, limits and stopping rule.
The eight linked variants isolate temporary retention (T), assembler listings
(L) and linker maps (M). TLM is the only variant with the actual assembler
input, its contemporaneous listing, the measured objects and relocations,
and the measured BFD map.

## Reproduce the comparison

Run from the repository root on Linux x86-64 with unprivileged nested
user/network namespaces and the host tools listed in the
[published toolchain recipe](../toolchain/README.md). Use Python 3.12 with
the pinned [generation requirements](../../../../requirements/oracle-generation.txt)
and GNU readelf and objdump for offline inspection. Have the permitted
`acceptance/`, `acceptance-inventory-v1.json` and package `inputs/` present
as regular files and directories in `build/incoming`. These inputs are
supplied locally. Use a new private state path for an independent run.

```sh
set -eu
umask 077
mkdir -p build/tmp build/cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1 GH_PAGER=cat PAGER=cat
state=build/capture-comparison
incoming=build/incoming
test ! -L "$incoming"
test -d "$incoming/acceptance"
test -d "$incoming/inputs"
test -f "$incoming/acceptance-inventory-v1.json"
nonregular=$(find -P "$incoming/acceptance" "$incoming/inputs" \
  "$incoming/acceptance-inventory-v1.json" ! -type f ! -type d -print -quit)
test -z "$nonregular"
mkdir "$state"
cp -R --no-dereference -- "$incoming/acceptance" "$incoming/inputs" "$state/"
cp --no-dereference -- "$incoming/acceptance-inventory-v1.json" "$state/"
sha256sum "$state/acceptance-inventory-v1.json"

unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain verify "$state/inputs" \
  > "$state/offline-inputs.log" 2>&1
for copy in measured repeat; do
  unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain replay "$state/inputs" \
    "$state/root-$copy" "$state/receipt-$copy.json" > "$state/root-$copy.log" 2>&1
done
diff -qr --no-dereference "$state/root-measured" "$state/root-repeat" \
  > "$state/root-comparison.log" 2>&1

unshare -Urn -- python3 -B -m oracle.call_pairs.capture_comparison run \
  "$state/acceptance" "$state/acceptance-inventory-v1.json" "$state/matrix" \
  "$state/root-measured" "$state/receipt-measured.json" \
  "$state/root-repeat" "$state/receipt-repeat.json" > "$state/matrix.log" 2>&1
```

The runner verifies the 594-file original inventory, published source and
tool bindings, inspection records and exact historical commands before the
matrix. That pinned original used `--chdir /tmp` followed by `--chdir /work`.
New plans and dispatches use the current upstream sandbox constructor. With
the #2157 correction it emits only `--chdir /work`. Each dispatch checks its
full root and receipt immediately before entering bubblewrap. The runner
retains the plans, logs, receipts, commands, staged artifacts and resource
observations per attempt. An incomplete attempt stays in place and returns a
failing matrix status. The last four independent per-setting captures use the
separately replayed root. Keep both roots and their receipts available during
offline replay.

### Check audit outputs

Define this helper before running either audit example. It checks the exit
status against the summary, including the complete four-setting census and
both twin results. Historical replay also checks the external commitment and
the exact retained setting outcomes.

```sh
check_audit_summary() {
  python3 -B - "$@" <<'PY'
import json
from pathlib import Path
import re
import sys

summary_path, status, *historical = sys.argv[1:]
path = Path(summary_path)
try:
    if path.is_symlink() or not path.is_file():
        sys.exit(f"Missing or nonregular audit summary at {path}")
    summary = json.loads(path.read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    sys.exit(f"Cannot read audit summary at {path}: {exc}")

outcomes = {"0": "strict match across four settings", "1": "bounded stop"}
if (status not in outcomes or not isinstance(summary, dict)
        or summary.get("outcome") != outcomes[status]):
    sys.exit(f"Unexpected audit exit or outcome at {path}")

digest = summary.get("matrix_inventory_sha256")
if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or (historical and digest != historical[0])):
    sys.exit(f"Unexpected matrix inventory digest at {path}")

settings = {"gcc-c-O0", "gcc-c-O2", "clang-c-O0", "clang-c-O2"}
cells = summary.get("cells")
if not isinstance(cells, dict) or cells.keys() != settings:
    sys.exit(f"Unexpected audit settings at {path}")

matched = set()
for name, cell in cells.items():
    twins = cell.get("strict_equal") if isinstance(cell, dict) else None
    if (not isinstance(twins, dict) or twins.keys() != {"rich", "stripped"}
            or any(type(equal) is not bool for equal in twins.values())
            or cell.get("attempts_inspected") != 9):
        sys.exit(f"Incomplete audit for {name} at {path}")
    equal = all(twins.values())
    expected = "strict match in this setting" if equal else "strict loaded equality failed"
    if cell.get("state") != expected:
        sys.exit(f"Unexpected state for {name} at {path}")
    if historical and set(twins.values()) != {name == "gcc-c-O0"}:
        sys.exit(f"Unexpected historical twin results for {name} at {path}")
    if equal:
        matched.add(name)

if (status == "0") != (matched == settings) or (historical and matched != {"gcc-c-O0"}):
    sys.exit(f"Audit outcome disagrees with the setting results at {path}")
PY
}
```

### Audit a matrix built with the current runner

```sh
set -eu
audits=$(mktemp -d "$state/audits-current.XXXXXX")
for copy in a b; do
  rc=0
  unshare -Urn -- python3 -B -m oracle.call_pairs.capture_comparison audit \
    "$state/acceptance" "$state/acceptance-inventory-v1.json" "$state/matrix" \
    "$state/root-measured" "$state/receipt-measured.json" \
    "$state/root-repeat" "$state/receipt-repeat.json" \
    --inspection "$audits/$copy" > "$audits/$copy.log" 2>&1 || rc=$?
  printf '%s\n' "$rc" > "$audits/$copy.exit"
  check_audit_summary "$audits/$copy/summary.json" "$rc"
done
cmp "$audits/a/summary.json" "$audits/b/summary.json"
cmp "$audits/a/matrix-inventory.json" "$audits/b/matrix-inventory.json"
for cell in gcc-c-O0 gcc-c-O2 clang-c-O0 clang-c-O2; do
  cmp "$audits/a/$cell/comparison.json" "$audits/b/$cell/comparison.json"
done
```

### Audit either retained matrix from before #2157

Use the matrix's original state path and both verified roots and receipts.
Set `state` to that directory and `historical_sha256` to its independently
recorded digest from the table. The digest commits to the full matrix tree,
including every plan and invocation. It covers compact JSON mapping relative
POSIX paths to `[size, sha256]`, with sorted keys and one final newline. The
published commitments are separate from the hashes of formatted inventory
files. [Independent inventory record](https://github.com/minsago-elite/decomp_thing/issues/2158#issuecomment-7896725455)

| Matrix | Canonical inventory SHA-256 |
| --- | --- |
| Candidate B author | `5bd3425c0a3b84a310e9839a81d69a07b1c537dc66d9f55e278f1640671e923f` |
| Candidate B independent repeat | `636cd5c7668eb53132313474eea9276a5d9a4b63ca4cc44f0e28ddff3b5f49b9` |

```sh
set -eu
: "${state:?set state to the retained matrix state directory}"
: "${historical_sha256:?set the independently recorded matrix digest}"
audits=$(mktemp -d "$state/audit-historical.XXXXXX")
rc=0
unshare -Urn -- python3 -B -m oracle.call_pairs.capture_comparison audit \
  "$state/acceptance" "$state/acceptance-inventory-v1.json" "$state/matrix" \
  "$state/root-measured" "$state/receipt-measured.json" \
  "$state/root-repeat" "$state/receipt-repeat.json" \
  --historical-matrix-sha256 "$historical_sha256" \
  --inspection "$audits/inspection" > "$audits/audit.log" 2>&1 || rc=$?
printf '%s\n' "$rc" > "$audits/audit.exit"
test "$rc" -eq 1
check_audit_summary "$audits/inspection/summary.json" "$rc" "$historical_sha256"
```

The historical option is audit-only. A matching inventory digest selects the
exact two-`--chdir` recipe for every matrix plan and guest invocation. Use the
published digest for the retained run. A malformed digest, a digest from the
other run or a changed matrix exits 2 before inspection. With the #2157
correction, omitting the option for a historical matrix also exits 2 because the
plans differ from the current command. A corrected matrix supplied with its
own digest in historical mode likewise fails the exact plan check. Original
evidence always uses its separately pinned inventory and historical recipe.

### Interpret the audit status

Audit exit 0 means a strict match in every setting. Exit 1 means a complete
bounded stop, including a mapped descriptor difference even if the masked
diagnostic agrees. Exit 2 means evidence was unavailable. Missing or changed
original evidence, a missing repeat, a mismatched call census or changed call
ownership can make the audit unavailable even when a literal comparison has
already found differences. Available literal results stay visible in the cell
report whenever the audit reaches that comparison. The audit reads the
retained artifacts and invokes host inspection tools only. It keeps exact
reports for the original comparison, every comparison against off, the
single-toggle diagnostics and the fresh TLM rebuild. Reports keep file
offsets, per-image hashes, both sides of each interval, load mapping and
permissions, zero-fill ranges and dynamic relocation effects. Section and
symbol tables, object relocations and actual child arguments are recorded
alongside the normalized views. The two original toolchain receipt
commitments survive in the logs. The original receipt files and roots are
outside the retained input and are unavailable for replay. The fresh
receipts describe the two independently installed pinned roots.

## Outcome on the authored controls

All 36 linked attempts and 216 guest steps succeeded. The four repeated
TLM workspaces match their measured ones byte for byte. Both audit passes
reproduce the original setting outcomes and inventories.

| Setting | TLM rich / stripped | Single-toggle result |
| --- | --- | --- |
| GCC O0 | Equal / equal | All eight variants have strict loaded equality |
| GCC O2 | Different / different | Every variant with L differs |
| Clang O0 | Different / different | Every variant with T differs |
| Clang O2 | Different / different | Every variant with T differs |

For each unequal original, the 20-byte build-ID descriptor differs in a
read-only load in both twins. The rich ELF also changes one mapped byte of
`e_shoff` at offset 40. The rich files have additional file-only changes
in nonallocated data, padding and the section table. There are 1,912 such
changed offsets for GCC O2, 2,078 for Clang O0 and 2,149 for Clang O2.
The stripped files have zero additional differences. Load geometry,
permissions, zero fill, executable bytes and dynamic relocation effects
agree. Masking both the section-table header fields and the build-ID
descriptor makes the three affected loaded comparisons agree diagnostically.
The literal comparisons remain withheld.

GCC O2 listings change the callee object's `.debug_line` and its relocation
table. The raw line program replaces a compact advance with an explicit
address setting and a separate line advance. It gains one relocation. The
caller object is unchanged. Clang temporary retention splits the normal
combined frontend into preprocessing, LLVM bitcode emission and assembly
generation. It changes both objects' `.debug_info`, line programs, line
strings and debug relocations. The line tables gain a file entry and an
additional relocation. Object symbols, allocated section bytes and call
relocations agree. Adding the BFD map alone leaves the link images
unchanged in all settings.

The full captures reproduce two ordinary calls per setting with the same
caller ownership, complete bytes and destinations in both twins. The rich
image supplies typed evidence. Each optimized setting has two unique typed
return associations, checked in both coordinate directions. The four unoptimized
machine calls have missing typed coverage and remain unproved. The results
establish zero negatives.

No variant in the frozen set delivers both the required contemporaneous
evidence and strict equality in all four settings. The result is bounded
to the two authored inputs, the pinned toolchain and the frozen flags.
The capture prerequisite remains blocked under the registered rule.

## Bounded verification

Run twice in a Linux environment with Python 3.12 and the pinned generation
requirements. The test fixtures need no downloaded packages beyond the Python
requirements, retained data, compiler, privileged namespace or external
inspection command. The outer `unshare` isolates networking for local proof.

```sh
for copy in a b; do
  unshare -Urn -- python3 -B -m unittest discover -s tests/oracle \
    -p 'test_call_pair_capture_comparison.py' -v
done
unshare -Urn -- python3 -B -m unittest discover -s tests/oracle \
  -p 'test_call_pair_compiler_controls.py' -v
python3 -B scripts/check-generic-leakage.py --json
git diff --check dfdde19c95351c97f759b31a4c28ffed471c2dd7
git diff --check a0bab0273e7b574ae17aca51981ee31f8da95050
git diff --check
```
