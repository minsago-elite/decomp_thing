# Call-pair evaluation protocol v1

**Decision [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122) · `cpe-v1`.**
For one stripped Linux x86-64 ELF image, how precisely and completely does a
tool recover directed pairs of internal entries connected by ordinary direct
calls? The primary answer is an interval for each metric, conditional on the
verified entries and the available reference evidence. The
[hand controls](call-pair-controls-v1.md) give the expected sets, counts and
decisions.

## Decision record

| Independent record | Proposal and disposition |
| --- | --- |
| [Astra](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887498266) | Use exact emitted starts, typed sites, a blind reference and independent final-link coverage. Keep failures unscored. Compare tools on shared completions of the unknown labels. The ruling clarifies decisions when a denominator is zero. |
| [Fable](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887964885) | Independently reproduced the BC-visible control. Proposed compiler completeness plus site accounting, family-level uncertainty and a separate shared-decoder analysis. Also proposed scoring failures as empty in one comparison and bounding hidden sites when justified. |

The [final ruling](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888221673)
requires **both** compiler accounting and independent final-link evidence
for primary absence. A compiler may omit a call, and several extent labels
can share a compiler source. The relaxed analysis below isolates the effect
of dropping compiler completeness. There is no hidden-site budget and no
failed-as-empty comparison. The [arithmetic review](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888350596)
clarifies the empty-output and imputation cases.

This is a research measure. The [historical scorer](../../oracle/gcc/report_call_edges.py)
includes tail calls and keeps its own denominators. The production gates in
[#681](https://github.com/minsago-elite/decomp_thing/issues/681) and
[#691](https://github.com/minsago-elite/decomp_thing/issues/691) are unchanged.
A matching pair alone establishes neither a site match nor runtime
feasibility. No ABI, source or behavioral recovery claim follows.

## Freeze and verify each row

1. **Register before outcomes.** Under [#2124](https://github.com/minsago-elite/decomp_thing/issues/2124),
   freeze the sampling frame, admissions, upstream families, pilot and holdout
   split, compiler and optimization settings, confirmatory rows, tools,
   adapters, supported transfer semantics, resource limits, retry and failure
   rules, comparisons and review sampling. Assign entire upstream families
   to one side of the split. Check forks, duplicate projects and shared
   generated code for dependence before assigning variants.
   The GCC 16.2 driver and authored or archival controls stay in development.
   Keep project profiles separate from the measurement rules.
2. **Commit predictions blind.** Give isolated workers only the stripped input
   and frozen tool configuration. Preserve immutable raw outputs and logs
   before filtering, including failures, diagnostics, time and peak memory.
   Seal every tool's predictions before the recovery side can see rich
   bytes, debug material, reference labels or adjudications. Keep Ghidra
   bundled through its Java APIs, with no `GHIDRA_HOME` or external
   `analyzeHeadless` dependency.
3. **Commit the reference blind.** An independent custodian behind the
   authenticated oracle boundary seals the entry inventory, site census,
   gaps, evidence and labels for a single common reference before seeing
   any tool predictions. Construction can run in parallel with recovery.
   Preserve hashes, byte lengths, identities and witnessed order for both
   commitments. Join only after both are sealed.
4. **Audit exposure.** Record who could see which materials and when,
   including prior access, missing attestations and deviations. Historical
   data with unknown blinding cannot demonstrate prospective isolation.
   Retain compromised rows and withhold confirmatory use. Never tune on
   held-out results, select a best retry or replace an unfavorable row.
   A change of policy needs a versioned decision before held-out access.

For each capture independently, verify the source revision and tree, build
recipe, flags, environment, manifest, runtime, tool and decoder versions.
Verify hashes and byte lengths for the exact input, canonical functions,
model, request and outputs against the original artifacts. Replay
the raw record census and normalization with the bound model. A matching
name, build ID or declared digest alone is insufficient. Keep missing
provenance explicit. Never substitute a model or mapping from another run.

Derive rich and stripped twins from the same final link. Check the ELF
layout and load mapping, permissions, file-backed code and data bytes,
zero-fill and relocation effects at the common image base. Explain any stripping
differences and verify identical loaded semantics. Bind both to the same
canonical function identities. Map linked addresses to checked image RVAs
by subtracting the lowest nonempty `PT_LOAD` virtual address after accounting
for load bias. Reject overflow and incompatible mappings. A failed twin or
source binding invalidates the comparison.

## From observations to pairs

Let `F` be the independently verified inventory of distinct emitted internal
function starts in this image. The universe is **`Ω = F × F`**, conditional
on that inventory. Report its coverage and every omitted or uncertain
entry. If the inventory cannot be verified, withhold the primary row.
No bound extends to functions outside `F`. A missed function stays in `F`
on both axes, even if it has no recovered sites.

A pair `(c,d)` is positive in the underlying program if at least one
ordinary direct call owned by `c` targets **exactly** `d`. Include recursion.
Collapse proven aliases at one start and retain distinct emitted starts,
including clones. Attribute split or cold fragments only to a unique owner.
Keep ambiguous folds and unresolved owners visible. Never round interior
targets to entries, rematch by name or follow forwarding chains to invent
a call. Record tail transfers, indirect or virtual calls, imports, PLT and
thunk forwarding separately from ordinary direct internal calls.

Use the [#1726 site ledger](../structural-call-population-v1.md) on **both**
sides. Preserve the selected functions, original mapping and exclusions.
Report the following reconciliation for each source and side.

| Level | What to retain and count |
| --- | --- |
| Raw records | Every `(sourceId, recordId)` occurs once in a normalized site's source group or an explicit ledger owner exclusion. Show group multiplicities and exclusion reasons. Only the admitted owner partition permits a ledger exclusion. |
| Sites and gaps | Keep typed coordinates, category, evidence state, original targets and references, including unowned, unlocated, off-canonical, unobservable, contradicted and unmatched records. Retain unresolved recovery in its site denominator. List coverage gaps and affected ranges separately with unknown site counts where necessary. |
| Pair projection | Show raw endpoint keys where available, eligible site counts, distinct directed keys, repeated sites per key and every reason a record cannot enter the pair view. Use disjoint dispositions for totals and mark overlapping diagnostics. Pair-only sources cannot supply a site count. |
| Callers | Report distinct eligible starts, callers represented by claims and by known positives, callers with any unknown outgoing pair, callers with unknown claims and complete callers. Separately count unresolved owner records and distinct raw owners where identifiable. |

Derive each tool's fixed set `P ⊆ Ω` from its sealed ordinary direct-call
claims with both caller and callee starts in `F`. Keep a claim even when
the reference has no matching site or contradicts the claimed destination.
Collapse repeated pairs only here. Preserve every excluded or unresolved
record in the ledger. Neither missing observations nor agreement between
tools can supply a truth label.

## Evidence for a pair

**Positive.** Require a concrete typed DWARF call site under the emitting
subprogram, with strict linkage to the exact callee definition. Resolve a
cross-unit declaration only by unambiguous linkage to a unique emitted
definition. Independently of the tested recovery, verify the entire
ordinary direct-call instruction, its unique caller ownership and its
encoded destination in stable final bytes. A caller with incomplete
coverage can still supply such a site.

Respect [typed raw coordinates](../full-tree-call-coordinates-v4.md).
Anchor by owner and instruction RVA. Keep `DW_AT_call_pc` distinct from
`DW_AT_call_return_pc`, which may equal the next instruction or function
start. With only a return PC, require an independently verified one-to-one
association in both directions from oracle evidence explicitly carrying
both kinds under #1726. Preserve pre-entry and unalignable coordinates.
Fixed subtraction, equal integers, matching endpoints and recovery output
cannot supply the association.

**Primary negative.** For `(c,d)` require all three conditions.

1. Independently substantiate exhaustive ownership of every same-link
   fragment of `c`, including possible split ranges. Correlated symbol,
   compiler and range hints alone cannot establish exhaustiveness.
2. Require concrete all-calls completeness for that emitted caller and
   account for every relevant record. A tail-only assertion cannot cover
   ordinary calls.
3. Demonstrate stable final code and a superset of every possible admissible
   direct-call encoding across the owned ranges. Show that **no** candidate
   targets `d`. A possible window can block absence without proving a call.

An unassigned gap that could belong to the caller, uncertain relocation,
unsupported encoding or conflict defeats every proof that depends on it.
Leave unproved memberships unknown. The proven negative set can be empty.

**Relaxed absence sensitivity.** Drop only condition 2, keep the same
positives and verify `N_primary ⊆ N_relaxed`. Report both versions and the
changed pairs. Promotion requires evidence under
[#2123](https://github.com/minsago-elite/decomp_thing/issues/2123) and a
versioned decision before held-out access.

## Counts and identification bounds

For each tool, image and reference view, let `K` and `N` be the disjoint
sets of established positives and negatives. Set `U = Ω ∖ (K ∪ N)`. A
completion has truth `T = K ∪ S` for any `S ⊆ U`. Report all six cells.

| Reference | Predicted | Unpredicted |
| --- | --- | --- |
| Positive | `h` hits in `P ∩ K` | `m` misses in `K ∖ P` |
| Negative | `f` demonstrated errors in `P ∩ N` | `q` confirmed negative nonclaims in `N ∖ P` |
| Unknown | `u` unknown claims in `P ∩ U` | `v` unknown nonclaims in `U ∖ P` |

Check `p = |P| = h+f+u`, `k = |K| = h+m`, `|N| = f+q`,
`|U| = u+v` and `|Ω| = p+m+q+v`. Report known claim coverage
`(h+f)/p` alongside the raw counts. Use exact integer numerators and
denominators. A zero denominator is null in every view.

| Quantity | Required | Result |
| --- | --- | --- |
| Precision | `p > 0` | `[h/p, (h+u)/p]` |
| Known-positive recall | `k > 0` | `h/k` |
| Full recall over `Ω` | `k > 0` | `[h/(k+v), (h+u)/(k+u)]` |

The lower endpoints assign truth to all unknown nonclaims and no unknown
claims. The upper endpoints reverse that assignment. For a completion
adding `a` predicted and `b` unpredicted positives, the numerators are
`h+a` and recall's denominator is `k+a+b`. These extrema require no
assumption about how debug records go missing. With `k=0` both recall
reports are unavailable by policy, even if a completion could supply a
positive. A successful `p=0` gives null precision and zero recall for `k>0`.

## Comparisons at fixed predictions

Keep the original counts and intervals beside each comparison. Identify
the reference version, changes in evidence and any change of population.

**Missing as false.** On the full population assume every unknown absent,
so `S=∅`. Keep `P` and `K` fixed. Imputed precision is `h/p` and imputed
recall is `h/k`. Of `f+u` assumed errors, only `f` are established. This
comparison leaves the evidence partition intact.

**Complete callers.** Define `L = {c ∈ F : ({c} × F) ∩ U = ∅}`. Restrict
**both** claims and reference to `L × F`, testing only the first endpoint.
The callers in `F ∖ L` are exactly the first endpoints in `U`. A caller
with no claims can qualify. Report retained and dropped callers,
pair opportunities, predictions and positives. Subscript counts in this
scope with `L`. Precision is `h_L/p_L` and recall is `h_L/k_L`.

For **full-population abstention**, use only labels from complete callers
and abstain on every other claim. With `p>0` the precision interval is
**`[h_L/p, (p−f_L)/p]`**. All `p` predictions stay in the denominator,
including the `p−p_L` whose labels were set aside. The
[worked restriction](call-pair-controls-v1.md#complete-callers-and-abstention)
shows the difference.

**Additional positives.** Use a common set `W ⊆ U` of independently
adjudicated positive witnesses consistent with the sealed reference.
Compare `(K ∪ W, N, U ∖ W)` to the base on the same `Ω` and `P` for each
tool. Recompute all cells and bounds, counting new misses as well as hits.
No witness implies complete coverage.

**Shared decoder.** Keep [#1718](https://github.com/minsago-elite/decomp_thing/issues/1718)
machine witnesses that share a decoder with recovery in a separate overlap
sensitivity. Cross-tabulate both directions against claims and reference
labels, showing root restrictions and lost coverage. A shared witness alone
enters neither the base reference nor `W`. Flag contradictions and withhold
affected threshold support pending independent resolution.

Under #2123, stratify review by overlap and coverage limitations. Have
two reviewers independently classify same-build evidence blind to tested
labels and each other's conclusions. Record sample membership, weights,
sources, agreement, disagreements and abstentions. Resolve only on agreement
with evidence independent of the tested recovery and shared decoder.
Never extrapolate a reviewed label to unreviewed pairs.

Within-reference conflicts make the affected pairs unknown and remove
dependent closure. Retain original counts and publish each revision
separately with its reasons. Never silently repair a contradiction.

## Paired comparisons and uncertainty

Compare tools only on complete valid rows with the same image, verified
`F`, compatible ordinary-call semantics, common reference and defined
denominators for the comparison. If a tool cannot separate ordinary
direct calls from other transfers, retain its raw observations and withhold
that comparison. For every unknown pair use the **same** truth assignment
for both tools.

- For precision difference, give pair `x` weight
  `1[x ∈ P₁]/p₁ − 1[x ∈ P₂]/p₂`. Sum weights over `K`, then add the
  negative unknown weights for the minimum or the positive ones for the
  maximum.
- For recall difference, divide the signed hit-count difference by the
  common `|T|`. Its sign follows the numerator. For exact bounds at a fixed
  `|S|`, add that many smallest or largest unknown indicator differences
  `1[x ∈ P₁] − 1[x ∈ P₂]` to `h₁−h₂` and divide by `k+|S|`. Take the
  extrema across allowed sizes.
- Claim dominance only if one tool is at least as good on both metrics
  for every completion and strictly better on at least one in each
  completion. Report ties, tradeoffs and inconclusive comparisons.
  Independent choices of extreme labels can give impossible differences.

Report per-project bounds, label and caller coverage, exclusions, paired
effects and variation across matched settings. Show how each policy
changes denominators, decisions and rankings at fixed predictions.
Weight planned settings equally within each family, then weight families
equally. Retain all scheduled cells. Show sensitivity to missing cells
over `[0,1]` for each metric and `[−1,1]` for a paired difference using
the planned weights.

Identification bounds reflect unknown labels on the fixed population.
Report review sampling uncertainty and dependence from shared evidence
separately. For generalization, the independent unit is the upstream family.
Keep its settings together, report family counts and variability, and use the
sampling design and uncertainty plan registered under #2124. Repeated
builds or sites cannot increase the count of independent families.

## Joint 90% decision

Apply the target to primary precision and **full** recall for each
prespecified confirmatory row. Distinguish a complete run with incomplete
labels from an incomplete run. Partial, failed, missing and invalid rows
have null primary metrics and verdicts. Preserve their states, reasons,
outputs and diagnostics.

For each valid complete row, use the first applicable rule. Compare a
defined fraction `a/b` by comparing `10a` with `9b` before rounding.

1. **Refuted** if either defined upper endpoint is below `9/10`, even if
   the other metric is unavailable.
2. **Unavailable** if either metric is undefined and neither refutes.
3. **Supported** if both lower endpoints reach or exceed `9/10` and no
   unresolved contradiction blocks support.
4. **Indeterminate** otherwise. Flag any outstanding conflict explicitly.

For a family or panel, any decisive valid refutation survives missing
members. Support requires support on **every** scheduled member.
Otherwise report incomplete if any member lacks a usable decision, or
indeterminate if all are present but the evidence is inconclusive.
Publish all state counts. A weighted mean cannot override this decision.
See the [outcome controls](call-pair-controls-v1.md#row-and-family-decisions).
