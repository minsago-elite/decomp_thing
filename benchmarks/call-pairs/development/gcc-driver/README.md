# GCC driver historical call-pair measurement

This is an offline consistency check of evidence already retained for the GCC
driver development case ([#2131](https://github.com/minsago-elite/decomp_thing/issues/2131)).
It captures nothing, decodes nothing, explores no new target and reads no
held-out data. It adds no labels and changes no scorer. The retained historical
scorer, bound model, component verifier and the pinned
[replay inventory](../../replay/inventory.json) are used as they are. The
result confers no evidence authority, no production acceptance and no
permission to redistribute.

The historical v2 semantics stay separate from the `cpe-v1` research protocol
([decision](../../../../docs/decisions/call-pair-evaluation-v1.md)). The
populations and denominators differ, so nothing here maps one onto the other or
promotes a historical total.

## Run

CPython 3.12 or later, `pyelftools==0.33` (the historical scorer requires that
exact version) and an ordinary Git checkout that holds the machine producer
commit `98597c5f1c2c5865d75a1338761af1715bc8ce77` (see the
[replay notes](../../replay/README.md) for the fetch line). The command never
fetches. Run from the repository root.

```sh
mkdir -p build/tmp && export TMPDIR="$PWD/build/tmp"
out=$(mktemp -d build/call-pair-development.XXXXXX)
python3 -B scripts/verify-machine-call-component-evidence.py oracle/gcc/16.2.0/machine-call-component-v1/evidence.json
python3 -B oracle/gcc/call_pair_development.py --output "$out/run-a.json"
python3 -B oracle/gcc/call_pair_development.py --output "$out/run-b.json"
cmp "$out/run-a.json" "$out/run-b.json"
python3 -B -m unittest tests.oracle.test_gcc_call_edges tests.oracle.test_gcc_call_edge_bounds tests.oracle.test_gcc_call_edge_semantics tests.oracle.test_gcc_call_pair_development -v
```

`--output` must name a new file under `build/`. The command refuses to replace a
file and cannot write over retained evidence. It exits 1 and writes nothing on
any failed check. The output has no timestamps, host paths or private runtime
paths, so repeated runs on one checkout match byte for byte. The
`objectAvailability` key reports whether the study, machine and optional
external commits are present in the local object database, so it can differ
between a full and a shallow checkout. Compare the printed `measurementSha256` across
checkouts. It excludes this key, including optional external capture metadata.

## What it checks

1. **Pinned inputs.** The replay inventory's own commitments pass. The stripped
   and full twins, manifest, function oracle, bound model, binding,
   qualification, stored v2 report, source lock, build record and the machine
   request, evidence and report are each read and matched to the inventory's byte
   count and SHA-256. The model must be
   `0c6814473ef9e05d5b9f77c3fea837bc16e0812c4bb0c2e273bd5d695736f379`. The
   distinct decoded production replay model
   (`0c8f89f9346782f4bcc9ee4d421200aa7ba29122ce762eb4b267b64b0496d1c1`) is rejected
   by name. Loaded executable ranges are recomputed from both ELF program
   headers and compared with the oracle, manifest segments and the binding's
   target and range digests.
2. **Machine component.** The existing offline verifier runs unchanged. The
   command then rechecks that the report, request, evidence, limits, runtime,
   image base, full-twin input, manifest and canonical oracle name the same
   identities, and that all 12,844 canonical rows equal the function oracle.
   Output separates the upstream revision, producer history, build observations
   and unavailable attestations.
3. **Historical v2 partitions.** The historical scorer reruns on the retained
   inputs. Its report must equal the stored `call-edge-score.json` in content and
   bytes. Independently, the model's call lists give 8,905 distinct recovered pairs
   that must split exactly into 5,536 matched, 1,358 unknown, 0 demonstrated
   false and 2,011 excluded (6,894 eligible), with no missing known positive. The
   10 tail-marked reference pairs, the stored precision bounds (5,536 to 6,894 of
   6,894) and recall (5,536 of 5,536) are recomputed. Set-membership digests pin
   each partition, so a swap that leaves every count unchanged fails.
4. **Retained detail.** Raw counts, repeat groups, exclusion and unknown pairs
   with their reason sets, and caller coverage are kept. The field
   `historical.scoreableCallerCoverage.rows` preserves all 3,284 records
   in the original score's `callerCoverage` order, including the caller RVA,
   completeness attributes, limitations and unresolved site counts.
   The historical lists lack per-site records. Site information and
   reference-side repeat groups are marked unavailable. The retained call-site kind counters overlap
   and are flagged non-additive with no total. Reason sets are reported by exact
   combination, never as per-code totals.
5. **Machine sites.** The 3,430 roots and 15,376 sites are recounted from the
   report. 11,174 positive internal sites collapse to 6,417 directed pairs, each
   keeping its site links. 4,202 unresolved sites keep their dispositions. The 891
   zero-call roots are listed. The 12 roots with ownership problems and the 695
   with traversal stops are reported with their measured overlap. Coordinates,
   extents, fall-through addresses and target identities are checked per site.
6. **Limits.** The original qualification stays incomplete, unscored and
   non-release. Negative completeness is false. Both captures use the same
   bundled Ghidra decoder archive, so agreement between them is not independent
   evidence about disputed pairs. Missing machine producer history fails the
   command. Missing study or external history is reported as unavailable.

The output identifies several gaps in the retained evidence. These include
the historical exporter source commit and tree, the machine producer JAR's
source-to-binary attestation (its digest is a build observation), the machine
capture's JVM version and peak memory, the historical export's host resources,
an independent same-build
listing or linker map for disputed sites, and per-site records for the
historical pair lists.

The [separate overlap analysis](https://github.com/minsago-elite/decomp_thing/issues/2134)
covers cross-tabs and caller restrictions. This command does not join the
machine pairs to recovered pairs or adjudicate disagreements.

## Observations

On Linux x86-64 with CPython 3.12.13, Git 2.56.1 and pyelftools 0.33,
two network-isolated runs on a checkout with all three histories produced
identical JSON in 18.76 and 19.03 seconds. Peak child RSS through the two
runs was 413,684 KiB. The output was 2,065,369 bytes with SHA-256
`dcd2534135b191d9f2d21153ac80e8193affb2c60b90ce917c9c44be9fd05af9`.
The measurement digest was
`c3af1aeff305184188201c64af3561f23332e02caac3dc011b53a1251865e772`.

With only the machine producer history and no optional external capture
files, the measurement digest stayed the same. Without the required machine
producer commit, the command failed before writing the output file.
