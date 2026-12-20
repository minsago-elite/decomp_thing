# GCC driver historical call-pair overlap

Development-only usage notes for [#2134](https://github.com/minsago-elite/decomp_thing/issues/2134),
part of [#2123](https://github.com/minsago-elite/decomp_thing/issues/2123). The command
cross-tabulates the historical v2 claims and the machine witnesses of the GCC
driver by distinct directed pair, and re-applies the matched caller comparison
from the [development check](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7889827553).
It builds on the verified measurement of [#2131](README.md) and shares its limits:
it captures and analyses nothing new, adds no labels, never changes a reference
label, reads no held-out data and confers no evidence, production or
redistribution authority. Historical v2 stays apart from the `cpe-v1` research
[protocol](../../../../docs/decisions/call-pair-evaluation-v1.md); no number
here maps one onto the other.

A shared witness means only that both sides name the same endpoint pair. It
cannot establish site identity, runtime behavior, accuracy or completeness. Both
captures use the same bundled Ghidra decoder, so their agreement is not
independent evidence about disputed pairs.

## Run

Same prerequisites as the [#2131 command](README.md#run): CPython 3.12 or later,
`pyelftools==0.33` and a checkout holding the machine producer commit
`98597c5f1c2c5865d75a1338761af1715bc8ce77`. The study and external histories are
optional. Nothing is fetched. Run from the repository root.

```sh
mkdir -p build/tmp && export TMPDIR="$PWD/build/tmp"
out=$(mktemp -d build/call-pair-overlap.XXXXXX)
python3 -B scripts/verify-machine-call-component-evidence.py oracle/gcc/16.2.0/machine-call-component-v1/evidence.json
python3 -B oracle/gcc/call_pair_development.py --output "$out/historical.json"
python3 -B oracle/gcc/call_pair_overlap.py --output "$out/overlap-a.json"
python3 -B oracle/gcc/call_pair_overlap.py --output "$out/overlap-b.json"
cmp "$out/overlap-a.json" "$out/overlap-b.json"
python3 -B -m unittest tests.oracle.test_gcc_call_edges tests.oracle.test_gcc_call_edge_bounds tests.oracle.test_gcc_call_edge_semantics tests.oracle.test_gcc_call_pair_development tests.oracle.test_gcc_call_pair_overlap -v
```

Use a fresh output path under `build/` for each run. The command checks the
inputs before writing and refuses to overwrite an existing file. Use only
outputs from successful runs. Compare the printed `measurementSha256` across
checkouts because it excludes `objectAvailability`, which depends on local
Git history. If the historical tests hit GnuPG's socket path limit, use a
shorter mount path for the same checkout and keep `TMPDIR` under `build/`.

## How it works

`call_pair_overlap.py` first runs the [historical replay](README.md#run).
It checks the pinned inputs, reruns the historical scorer and verifies the
machine component. It then rechecks two inputs against the resulting measurement.

- The decoded machine report (hash checked against the inventory). Its sites
  must equal the measurement's witness pairs and site lists, its roots the
  measurement's roots, flags included.
- The bound historical model, loaded through the bound loader. Its call lists
  must reproduce the verified recovered-pair digest. **Recovered-start status of
  an endpoint comes from this model's function starts**, not from the machine
  report.

No local JSON is trusted. Every record is derived inside the process from
byte-pinned inputs. `analyze` itself is pure over plain records, so each control
runs on a few synthetic roots, sites and pairs.

## Output

`overlap` holds:

- **`pairs`**: the exact membership, one row per distinct directed pair of the
  8,936 in the union of 8,905 historical recoveries and 6,417 witness pairs. A
  row keeps the historical status, the reason-set index of unknown and excluded
  pairs (the `reasonSets` table follows #2131's), the tail flag, every witness
  site instruction, recovery status of both endpoints, the caller's root class
  and its index in the historical caller coverage. The zero-based
  `callerCoverageIndex` points into
  `historical.scoreableCallerCoverage.rows` in `historical.json`.
  A null index means the caller has no recorded coverage row.
- **`roots`** and **`unresolvedSites`**: all 3,430 roots with recorded id, start,
  site count, flags and caller-scope status, and all 4,202 unresolved sites with
  their dispositions.
- **`crossTabs`**: both directions with empty categories shown.
- **`groups`**: the disjoint cells (`status/witnessed|unwitnessed`) with pair,
  site, repeated-witness and tail counts, endpoint-start status and caller
  classes. `witnessOnly` shows the two overlapping witness-only sets apart.
- **`rootAccounting`** and **`policies`**: the root join and the four caller
  policies in both views, with set digests.

Statuses are `matched` (known positive recovered), `unknown`, `fabricated`,
`excluded`, `missing-known` and `outside-recovery` (a witness no historical
record names). `fabricated` and `missing-known` are empty here but kept.

## What it shows

Witness direction, 6,417 distinct pairs: 5,309 matched, 1,077 unknown, 0
fabricated, 0 excluded, 31 outside recovery. The 31 fall outside eligible
recovery; with the 1,077 they make the 1,108 outside known positives. Historical
direction: 5,536 known positives (5,309 witnessed, 227 not), 1,358 unknown claims
(1,077 and 281), 2,011 excluded (none witnessed). All 31 have both endpoint
starts in the bound model. Of the 1,108, 12 have an unrecovered callee start.

The two denominators are never mixed. **Machine-only** applies a caller policy to
the witnesses and keeps the fixed historical totals (5,536 known, 1,358 unknown,
6,894 eligible, 2,011 excluded). **Symmetric** applies the same retained callers
to both sides.

| Omit roots with | Roots | Callers | Eligible claims (matched restriction) | Known witnessed (fixed / matched) | Unknown witnessed (fixed / matched) | Witness pairs | Outside eligible recovery |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nothing | 3,430 | 3,284 | 6,894 | 5,309 / 5,536 · 5,309 / 5,536 | 1,077 / 1,358 · 1,077 / 1,358 | 6,417 | 31 |
| ownership problems | 3,418 | 3,278 | 6,893 | 5,309 / 5,536 · 5,309 / 5,536 | 1,077 / 1,358 · 1,077 / 1,357 | 6,417 | 31 |
| traversal stops | 2,735 | 2,693 | 5,309 | 4,548 / 5,536 · 4,548 / 4,548 | 724 / 1,358 · 724 / 761 | 5,276 | 4 |
| either | 2,723 | 2,687 | 5,308 | 4,548 / 5,536 · 4,548 / 4,548 | 724 / 1,358 · 724 / 760 | 5,276 | 4 |

Machine evidence alone under the combined filter keeps 5,276 pairs: 4,548 known,
724 unknown, 4 outside. Historical claims stay at 6,894. The matched restriction
keeps 5,308 claims (4,548 known, 760 unknown). Under it all 227 known positives
without a witness disappear: their callers are roots whose traversal stopped. The
resulting 4,548 of 4,548 describes which callers remain. It does not prove
completeness; the missing witnesses are unobserved, not absent, and the machine
evidence claims no negative completeness. Held to the fixed historical sets, the
same witnesses cover 4,548 of 5,536.

## Decisions

- **Membership first.** Pair counts use distinct directed pairs.
  Pinned SHA-256 digests (the #2131 pair-digest form) cover the witness groups,
  the unwitnessed groups and each policy's retained sets, because equal counts
  can hide a changed membership. They were produced by this implementation and
  checked against the issue's totals; the base partitions stay pinned by #2131.
- **First endpoint only.** A pair is kept or removed by the caller's root. A
  retained caller whose callee root is masked keeps the pair; the number is
  reported as `retainedWithMaskedCalleeRoot`.
- **Roots.** Sites join roots by recorded root id and the root's start must equal
  the site's caller coordinate. Historical callers join by start coordinate,
  which is unique among roots. A root with no start (one) can own no pair, but it
  is counted, and its flags count in the union. A caller with no recorded root
  (six excluded pairs, two callers) carries no flag, so it is kept in every
  view; requiring a root would silently reduce 2,011 to 2,005. Removed roots are
  the union of both flags (12 + 695, no overlap here), never their sum.
- **Missing versus unaddressed.** Missing start and missing root are separate
  states: `rootsWithoutRva` and the `no-root` caller class.
- **Sites by disposition** follow the root of each site. The retained and
  removed maps omit zero counts. For example, the all-roots view has an
  empty `removedByDisposition` map because it removes no sites.
- **Historical site data.** The retained historical pair lists lack site
  records (#2131), so reference-side repetition is unknown. Repeated sites
  are observable only on the machine witness side.

## Limits and observations

The overlap report records the shared decoder in `source.sharedDecoder`.
Match `source.developmentMeasurementSha256` to the historical command's
printed `measurementSha256`. In `historical.json`, `authority.originalQualification`
and `authority.originalCompleteness` document incomplete qualification and
the limits of negative evidence. `provenance.unavailableAttestations` lists the
missing producer JAR attestation and independent same-build listing or link
map. No adjudication, sampling or new labels occurred.

On Linux x86-64 with CPython 3.14.11, Git 2.56.1 and pyelftools 0.33, two runs
produced identical bytes (1,419,434; SHA-256
`00ebcd292ff428e4128358753378243de0d84a897ff70abe883504281aa7d495`,
`measurementSha256`
`32f0e52c849929444399839bb85fcbbd5376d8631496742ba14374c65bcbf8d1`) in 21.2 and
21.0 seconds, with a peak child RSS of about 461,600 KiB. The command runs the
#2131 measurement (about 19 seconds) and adds roughly two seconds. The new tests
take about 90 seconds.
