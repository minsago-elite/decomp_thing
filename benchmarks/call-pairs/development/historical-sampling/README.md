# Historical sampling authored controls

These controls cover [#2146](https://github.com/minsago-elite/decomp_thing/issues/2146)
under the [historical review decision](../../../../docs/decisions/call-pair-historical-review-v1.md).
The aggregate input has 60 cells, including 37 empty cells. It reconciles
8,936 keys into 6,925 main and 2,011 excluded. The main allocation is 1,401
and includes the 1,108-key census with all 31 machine witnesses outside
recovery. The 13 occupied exclusion cells account for 77 diagnostic
allocations. The aggregate report contains cell counts and exact fractions.

## Run offline

Use CPython 3.12 with its standard library on Linux x86-64. The shell block
uses Bash, coreutils and util-linux `unshare`. On a host where unprivileged
network namespaces are unavailable, run inside an already isolated environment
and omit the `unshare -Urn --` prefix. From the repository root, use a
`python3` that resolves to CPython 3.12.

```sh
set -eu
mkdir -p build/tmp build/cache build/historical-sampling
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1 GH_PAGER=cat PAGER=cat PYTHONPATH="$PWD"
export LC_ALL=C

out=build/historical-sampling
fixture=benchmarks/call-pairs/development/historical-sampling/control.py
for run in 1 2; do
  unshare -Urn -- python3 -B -m unittest discover -s tests/oracle \
    -p 'test_call_pair_historical_sampling.py' -v > "$out/tests-$run.log" 2>&1
  for control in aggregate replay mutations; do
    unshare -Urn -- python3 -B "$fixture" "$control" \
      > "$out/$control-$run.json" 2> "$out/$control-$run.log"
  done
done
for control in aggregate replay mutations; do
  cmp "$out/$control-1.json" "$out/$control-2.json"
  sha256sum "$out/$control-1.json" "$out/$control-2.json"
done
```

Expect 17 tests, zero skips, 77 authored memberships and 16 evidence
identities in each replay. The exact replay comparison includes every
selected key, original form, evidence citation, check identity and cell
denominator. The mutation report contains eight rejected inputs. The tests
also check duplicate forms and evidence, transfer co-occurrence, independent
same-site and same-domain evidence, denominator retention, inference
suppression and exact probabilities.
The response bounds are checked independently by enumerating completed forms
over a bounded authored set of answers, citations and check results.

## Inputs and outputs

`allocate` consumes aggregate cell counts independently of the replay.
`replay` accepts directed pairs of authored endpoint tokens of the form
`sNNNN`, their explicit cell assignments and a caller-supplied tape. The
tape has one keyed 16-byte, unsigned big-endian priority per row in ascending
caller/callee order. The frame SHA-256 covers compact ASCII JSON of the
canonical rows `[key, group, caller_class, reasons]`. The tape SHA-256
covers concatenated priority bytes in that same order. Retain both
expected hashes independently of the replay inputs. Replay selects the
lowest priorities within each cell and returns membership in canonical
key order. Empty cells have null probabilities and weights. Fractions
serialize as `[numerator, denominator]`.

`account` consumes the trusted in-process result of `replay()` and accepts
initial forms in reviewer slots 1 and 2 for each selected key. An omitted
form is missing. A submitted form with an omitted question is incomplete.
A compromise reason makes the entire submitted form unusable for
indicator calculations. The report keeps both original records, including
compromised forms. Answers from a usable form stay fixed even if its peer
is missing or that form has a blank question. An explicit abstention is a
fixed answer and establishes the abstention indicator by itself. Original
agreement compares the initial answer categories on both questions,
including abstentions. A known category mismatch establishes disagreement.
Evidence replay determines corroboration separately. The original categories
distinguish a scoped no-candidate claim from a form that merely has no
other-transfer observation to report.

Each supplied, authored check links a selected pair, reviewer, question,
answer category and exact evidence citation to a check identity and result.
A site check stands for independent scope and boundary verification of
the whole instruction, stable bytes, transfer interpretation and exact
destination. A scoped no-candidate check stands for an exhaustive search of
supported encoding windows in the independently supported domain. Domain
identity covers both the image and the full ordered range list. Both
reviewers need distinct passing check identities and matching citations
to establish corroboration. A call and another transfer at distinct sites
can both be corroborated. Call and no-candidate assertions for the same
target and domain are a substantive conflict. So are call and other-transfer
interpretations that cite overlapping bytes in one image. Both kinds of
conflict prevent corroboration of the affected assertions. Domain and citation
disagreements remain visible.

Each of the six indicators is evaluated over feasible completions of blank
questions and missing or unusable forms. A new assertion may come with its
own independent check. Existing answers, citations and checks stay fixed.
For example, identical checked no-candidate assertions rule out conflict
when only the other-transfer answer is missing. Identical checked call
assertions can still face an overlapping transfer assertion in a blank
transfer answer.

An unavailable indicator can take either value across those completions.
Fixed assertions with failed or absent supporting checks, incompatible
citations, shared check identities or substantive conflicts cannot become
corroborated through completion. The report counts these as nonevents for
the corroboration indicator and retains the diagnostic records for
unsupported observations, evidence disagreements and unsubstantiated
agreements. Those records leave the underlying evidence unresolved. A
corroboration nonevent carries no claim about call truth.

Each selected key contributes once per indicator. Each cell reports the
ordered original response combinations, form states, keys with missing
forms, keys with unsupported evidence and substantive conflict events.
These counts can overlap. The unsupported evidence count includes keys
with unsupported assertions, evidence disagreements or known
unsubstantiated agreements. Sample completion counts run from observed
events through observed events plus unavailable outcomes. In a census
those counts also cover the full cell. Caller multiplicities record
shared callers within each cell and across the replay.

By default every cell is descriptive. The authored replay also exercises
`assume_fixed_independent=True` as a conditional arithmetic control.
Population inference under the historical design requires fixed
selection-independent responses and simple random sampling without
replacement within the cell. In that conditional view a populated main
cell can provide an exact weighted total for a fully observed indicator.
Partially sampled main cells also get an envelope of inclusive
hypergeometric limits over all feasible completions at 1/960 per tail,
the prespecified tail level for six indicators in each of four cells.
Census completion uncertainty, exclusion outcomes and operational
missingness are descriptive. With 58 events, two nonevents and four
unavailable outcomes among 64 of 4,548, the five completion limits
envelope to 3,390–4,544. Sample completion counts describe available
review outcomes. Hypergeometric limits also account for sampling.
Identification of call truth requires the separate evidence rules in
[cpe-v1](../../../../docs/decisions/call-pair-evaluation-v1.md).
