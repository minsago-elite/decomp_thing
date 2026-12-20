# Call-pair evaluation protocol v1

This document records the resolved development protocol for [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122). It defines a research measurement for stripped Linux x86-64 ELF programs. It does not change production requirements or gates in #681 or #691. The existing [structural call population ledger](../structural-call-population-v1.md) remains the site-accounting contract. Sampling-frame and family-selection details belong to [#2124](https://github.com/minsago-elite/decomp_thing/issues/2124). Independent disagreement adjudication belongs to [#2123](https://github.com/minsago-elite/decomp_thing/issues/2123).

## Decision record and resolution

The original proposals remain separately attributable. [Astra's decision record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887498266) proposed ordinary direct calls between exact internal starts, typed site evidence, an independently sealed reference, conservative closure requirements, and unavailable primary metrics for failed or partial rows. [Fable's independent decision record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887964885) agreed with the authored control arithmetic and proposed compiler completeness metadata, a failed-as-empty comparison, optional bounds on hidden sites, and family-level uncertainty. Its arithmetic checks were explicitly local checks, not project evidence.

The final [ruling](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888221673) adopted a stricter reconciled protocol. In particular, absence requires independent exhaustive ownership, concrete all-calls completeness, and stable final code with a demonstrated superset of admissible direct-call encodings. Failed, partial, missing, and invalid rows have no primary metric. there is no best-of-retry selection. Site budgets, optional hidden-site bounds, and the failed-as-empty proposal are not part of this version. The ruling preserves a primary reference and a separately named relaxed sensitivity, and requires common truth completions for paired comparisons.

**Review rationale.** two endpoint addresses alone establish neither a call site nor runtime feasibility. Compiler closure alone can omit calls or depend on evidence derived from the same decoder. A possible byte window alone establishes no positive. Thus positive proof and absence proof have distinct evidence requirements. Conflicts and unsupported encodings remain unknown. The ruling fixes these choices before held-out comparison. This protocol writes them down without extending the ruling.

## Estimand and frozen run

For one final linked image, the population is the set of directed pairs `(caller start, callee start)` where both endpoints are independently identified emitted internal function starts and at least one ordinary direct call transfers from the caller to the exact callee start. Self-pairs count. Repeated call sites collapse to one pair only in the pair view. Site-level evidence remains intact in the ledger. Tail transfers are recorded separately and do not enter this estimand.

`F` is the independent complete set of emitted internal starts, including starts missed by recovery. Proven aliases at one shared start collapse to one identity. Distinct emitted starts, including clones, remain distinct. A split function is assigned only when ownership is unique. Ambiguous folds remain unknown. A tool prediction is frozen from the stripped twin before any rich twin or reference exposure.

Freeze build and family identifiers, planned rows, budgets, rerun rules, adapters, tool and decoder versions, source and environment, input and output hashes and byte lengths, and witnessed order. Record immutable raw logs and every failure. Run analysis in isolated workers using strip-only inputs. Keep the reference with a separate blinded custodian. Do not tune after exposure, replace failures, or select a best retry. Ghidra is the bundled application dependency linked through its Java APIs. Production analysis must not require `GHIDRA_HOME` or an external `analyzeHeadless` installation. Preserve the authenticated oracle boundary.

For each rich/stripped twin pair, prove same-link identity and validate loaded bytes, flags, code and data, zero-fill, relocations, and model/runtime lineage. Coordinates are checked RVAs relative to the lowest nonempty `PT_LOAD`. Keep coordinate kinds typed, especially instruction and return PCs. A return PC may be the next function's address. it cannot be treated as an instruction address by subtraction. Preserve each capture's source and environment lineage separately.

## Site evidence and reference labels

Preserve the full raw site census, eligibility, and every exclusion reason. Keep imports, PLT and thunk forwarding, indirect calls, tail-only transfers, unknown and unresolved records distinct. Include exact self-pairs. Keep fragments unique by owner and coordinate. Missing functions remain in `F`. The [site ledger](../structural-call-population-v1.md) accounts for site populations and exclusions. It does not itself authenticate call sources or absence.

A primary positive requires concrete typed DWARF parentage, strict linkage, and independent confirmation of the complete emitted instruction, unique ownership, and encoded destination in stable linked bytes. It also requires a typed instruction location, or an independently verified one-to-one link to that instruction under the site ledger. Matching endpoint addresses alone, or a fixed subtraction from a return PC, is insufficient.

A primary negative for a candidate pair requires all three conditions:

1. Independently substantiated exhaustive ownership of the caller's same-link fragments.
2. Concrete all-calls completeness evidence with every relevant record accounted for.
3. Stable final code and a demonstrated superset of all admissible direct-call encodings that contains no candidate for this target.

A gap that could belong to the caller, uncertain relocation, conflict, or unsupported encoding defeats dependent absence proofs. A possible byte window establishes neither a positive nor a negative. Valid rows may have no proven negatives. The relaxed sensitivity drops only condition 2. It keeps the positive set and requires nested negatives. Promoting evidence or changing the protocol requires evidence under #2123 and a versioned decision before held-out access.

Tool agreement never creates truth. Missing observations never create truth. Shared-decoder contradictions flag the row and withhold affected support pending independent resolution. Within-reference conflicts become unknown and remove any dependent closure. Preserve original counts and each reference revision separately. Blinded reviewers independently classify the same-build evidence without seeing predicted labels or each other's decisions. Agreement is required for a resolved review label. Retain disagreement and abstention. Do not impute a label from a sample.

## Metrics and denominators

For a reference scope, let `P` be the frozen predicted pair set and `T` the reference truth with unknown membership retained. Partition predictions into `h` known hits, `f` proven false predictions, and `u` unknown predictions. Partition nonpredictions into `m` known positive misses and `v` unknown nonpredictions. Define:

`p = h + f + u`, `k = h + m`.

For `p > 0`, report precision identification interval `[h/p, (h+u)/p]`. For `k > 0`, report known-positive recall `h/k` and full recall interval `[h/(k+v), (h+u)/(k+u)]`. State known coverage and the imputed error count `f+u` when all unknown predictions are imputed false. True negatives outside predictions do not enter precision or recall denominators. Report the unknown nonclaim count `v` separately. If `k=0`, recall is unavailable. If `p=0`, precision is unavailable.

For complete callers `L`, use `L × F` and restrict on the first endpoint only, for both predictions and reference. Keep the first endpoint and complete truth scope. do not restrict callees. Report retained and dropped populations. If `f_L` is the known false prediction count in this restricted scope, report the full abstention interval `[h_L/p, (p−f_L)/p]` when `p>0`. A row with no known positives has unavailable primary recall even if a tool returned an empty set.

Report primary and relaxed absence views separately. Let `N` be the existing positive set. Also report an additional-positive-witness view for `W`, the new, common, independently adjudicated positives, with `W ∩ N = ∅` and consistency with the frozen reference required. Keep shared-decoder witnesses separate. A conflict creates a new version and is not silently merged into the existing counts.

For paired tools or settings, use the same completion of every unknown pair for both. For each pair `x`, its precision-difference coefficient is `1[x ∈ P1]/p1 − 1[x ∈ P2]/p2`. sum known contributions and take minimum and maximum by assigning each unknown pair according to the sign of its coefficient. Recall ordering uses the signed hit-count difference on the common positive-truth denominator. Dominance requires both tools to be never worse and one strictly better on every admissible completion. Otherwise report ties, tradeoffs, or inconclusive ordering. Do not compare tools under independently chosen truth completions.

## Comparison, uncertainty, and decisions

Keep project-level identification intervals distinct from sampling uncertainty. Prespecify confirmatory rows, family membership, panel handling, and failure reporting before outcomes. Report every planned row, including missing, failed, partial, and invalid rows, with its state and reason. A family or panel is supported only if every planned member is supported. A decisive refutation remains a refutation when rows are missing. otherwise report incompleteness or indeterminacy and all state counts. Weight settings within families and families equally. Missing-cell sensitivity spans `[0,1]` for a metric and `[-1,1]` for paired differences. Sampling and review uncertainty remain separate from identification bounds. Detailed sampling is specified by #2124.

For a valid complete row, compare unrounded integer fractions to `9/10`. Support the joint target only when both lower endpoints reach or exceed `9/10`. Refute the joint target if either defined upper endpoint is below `9/10`. Every other valid result is indeterminate. Equality at exactly `9/10` meets that endpoint. Use integer cross-multiplication. A completed empty prediction has unavailable precision and recall zero when known positives exist. With no known positives, recall is unavailable. Partial, failed, missing, or invalid rows receive no primary verdict and retain diagnostics. No retry selection or replacement is allowed.

Keep GCC development evidence and authored archival fixtures out of held-out evaluation. Do not use held-out results to select policy, thresholds, adapters, or rows. A version change creates a new immutable protocol and requires a decision before new held-out access. No production acceptance criterion changes under this protocol.
