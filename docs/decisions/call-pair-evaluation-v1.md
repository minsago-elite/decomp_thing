# Call-pair evaluation protocol v1

This document records the resolved development protocol for [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122). It defines a research measurement for stripped Linux x86-64 ELF programs. It does not change production requirements or gates in #681 or #691. The [structural call population ledger](../structural-call-population-v1.md) remains the site-accounting contract. Sampling and family selection belong to [#2124](https://github.com/minsago-elite/decomp_thing/issues/2124). Independent disagreement adjudication belongs to [#2123](https://github.com/minsago-elite/decomp_thing/issues/2123).

## Decision record

The original proposals remain separately attributable. [Astra's record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887498266) proposed ordinary direct calls between exact internal starts, typed site evidence, an independently sealed reference, conservative closure requirements, and unavailable primary metrics for failed or partial rows. [Fable's independent record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887964885) agreed with authored control arithmetic and proposed compiler completeness metadata, failed-as-empty comparison, optional bounds on hidden sites, and family-level uncertainty. Its arithmetic checks were local checks, not project evidence.

The final [ruling](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888221673) adopted the reconciled protocol below. It requires independent exhaustive ownership, concrete all-calls completeness, and stable final code with a demonstrated superset of admissible direct-call encodings for primary absence. Failed, partial, missing, and invalid rows have no primary metrics. There is no best-of-retry selection. Site budgets, optional hidden-site bounds, and failed-as-empty comparison are outside this version. This protocol records the ruling without adding policy.

Two endpoint addresses alone establish neither a call site nor runtime feasibility. Compiler closure alone can omit calls or depend on evidence from the same decoder. A possible byte window establishes no positive. Positive and negative claims therefore have separate evidence requirements. Conflicts and unsupported encodings remain unknown.

## Estimand and frozen run

For one final linked image, the population is the directed pairs `(caller start, callee start)` where both endpoints are independently identified emitted internal function starts and at least one ordinary direct call transfers from the caller to that exact callee start. Self-pairs count. Repeated call sites collapse to one pair only in the pair view. Site evidence remains intact in the ledger. Tail transfers are recorded separately and do not enter this estimand.

`F` is the independently established complete set of emitted internal starts, including starts missed by recovery. Only when `F` is verified, define the pair universe `Ω=F×F`, including every self-pair. Proven aliases at one shared start collapse to one identity. Distinct emitted starts, including clones, remain distinct. Assign split functions only when ownership is unique. Ambiguous folds remain unknown. Freeze every tool prediction from the stripped twin before exposure to a rich twin or reference.

Freeze build and family identifiers, planned rows, budgets, rerun rules, adapters, tool and decoder versions, source and environment, input and output hashes and byte lengths, and witnessed order. Record immutable raw logs and every failure. Run analysis in isolated workers using stripped-only inputs. Keep the reference with a separate blinded custodian. Do not tune after exposure, replace failures, or select a best retry. Ghidra is a bundled application dependency linked through its Java APIs. Production analysis must not require `GHIDRA_HOME` or an external `analyzeHeadless` installation. Preserve the authenticated oracle boundary.

For each rich and stripped twin, prove same-link identity and validate loaded bytes, flags, code and data, zero-fill, relocations, and model/runtime lineage. Coordinates are checked RVAs relative to the lowest nonempty `PT_LOAD`. Keep coordinate kinds typed, especially instruction and return PCs. A return PC may equal the next function address. It cannot be treated as an instruction address by subtraction. Preserve each capture's source and environment lineage separately.

## Site evidence and labels

Preserve the full raw site census, eligibility, and every exclusion reason. Keep imports, PLT and thunk forwarding, indirect calls, tail-only transfers, unknown records, and unresolved records distinct. Include exact self-pairs. Keep fragments unique by owner and coordinate. Missing functions remain in `F`. The [site ledger](../structural-call-population-v1.md) accounts for site populations and exclusions. It does not authenticate call sources or absence by itself.

A primary positive requires concrete typed DWARF parentage, strict linkage, and independent confirmation of the complete emitted instruction, unique ownership, and encoded destination in stable linked bytes. It also requires a typed instruction location, or an independently verified one-to-one link to that instruction under the site ledger. Matching endpoint addresses alone and fixed subtraction from a return PC are insufficient. Stable bytes alone never establish a positive.

A primary negative for a candidate pair requires all three conditions:

1. Independently substantiated exhaustive ownership of the caller's same-link fragments.
2. Concrete all-calls completeness evidence with every relevant record accounted for.
3. Stable final code and a demonstrated superset of all admissible direct-call encodings that contains no candidate for this target.

A gap that could belong to the caller, uncertain relocation, conflict, or unsupported encoding defeats dependent absence proofs. A possible byte window establishes neither a positive nor a negative. A valid row may have no proven negatives. The relaxed sensitivity drops only condition 2. It keeps the positive set and requires nested negatives. Promotion of evidence or any protocol change requires evidence under #2123 and a versioned decision before held-out access.

Tool agreement never creates truth. Missing observations never create truth. Shared-decoder contradictions flag the row and withhold affected support pending independent resolution. Within-reference conflicts become unknown and remove dependent closure. Preserve original counts and each reference revision separately. Blinded reviewers independently classify same-build evidence without seeing predicted labels or each other's decisions. Agreement is required for a resolved review label. Retain disagreement and abstention. Do not impute a label from a sample.

## Metrics and denominators

For one reference view, let `P⊆Ω` be the frozen predicted pair set. Let `K` be known positive pairs and `N` proven negative pairs, with `K∩N=∅`. Define `U=Ω\(K∪N)`. A completion chooses `S⊆U`, and truth is `T=K∪S`.

Partition predictions into `h` known hits, `f` proven false predictions, and `u` unknown predictions. Partition nonpredictions into `m` known positive misses and `v` unknown nonpredictions. Thus `p=h+f+u=|P|` and `k=h+m=|K|`. Report `|N\P|`, the proven negatives not predicted. For `p>0`, precision identification bounds are `[h/p,(h+u)/p]`. For `k>0`, report known-positive recall `h/k` and full recall bounds `[h/(k+v),(h+u)/(k+u)]`. Known coverage is `(h+f)/p` when `p>0`. State the imputed error count `f+u` when unknown predictions are imputed false. True negatives outside predictions do not enter precision or recall denominators. Report `v` separately. If `k=0`, recall is unavailable. If `p=0`, precision is unavailable.

For complete callers `L`, the comparison universe is `L×F`. Restrict on the first endpoint only for both predictions and reference. Keep the first endpoint and complete truth scope; do not restrict callees. Report retained and dropped populations. If `f_L` is the known false prediction count in this restricted scope, the missing-as-false precision and recall are `h_L/p_L` and `h_L/k_L`, calculated with the same evidence. The x-axis restriction changes only the eligible first endpoint. Report abstention `[h_L/p_L,(p_L−f_L)/p_L]` when `p_L>0`. A scope with no known positives has unavailable recall, including when a tool returned an empty set.

Report primary and relaxed absence views separately. Let `W⊆U` be additional, common, independently adjudicated positive witnesses, disjoint from `K` and consistent with the frozen reference. Add `W` to `K`, then recompute metrics. Keep shared-decoder overlap distinct from independent `W`. Agreement adds no data. A conflict creates a new reference version and is not silently merged into existing counts.

For paired tools or settings, use the same completion of every unknown pair for both. For precision difference, each unknown pair's coefficient is `1[x∈P1]/p1−1[x∈P2]/p2`; sum known contributions and assign each unknown according to coefficient sign to obtain the extrema. Recall ordering uses the signed hit-count difference on the common positive-truth denominator. Dominance means one tool weakly beats the other on both metrics for every completion and is strictly better on at least one metric for every completion. Otherwise report ties, tradeoffs, or inconclusive ordering. Never choose independent truth completions for paired tools.

## Comparison, uncertainty, and decisions

Compare tools only on the same build, compatible semantics, common verified `F`, and common reference. Both rows must be complete, with relevant denominators defined. Failed, partial, invalid, or missing rows have null primary metrics and verdicts. Keep diagnostics and state reasons.

Prespecify confirmatory rows, family membership, panel handling, and failure reporting before outcomes. Report every planned row, including missing, failed, partial, and invalid rows, with state and reason. A family or panel is supported only if every planned member is supported. A decisive valid refutation remains a refutation when rows are missing. Otherwise, if any member is unavailable or missing, report incompleteness; if all are complete but inconclusive, report indeterminacy. Include all state counts.

Weight settings within families and families equally. Report per-project coverage and matched-setting variability. Treat repeated variants of one project as dependent observations, never as independent projects. Compiler-derived labels may share provenance, so disclose their common sources and retain that dependence in uncertainty reporting. Missing-cell sensitivity spans `[0,1]` for a metric and `[-1,1]` for paired differences. Keep sampling and review uncertainty separate from identification bounds. Detailed sampling is specified by #2124.

For a valid complete row, compare unrounded integer fractions with `9/10`. Support the joint target only when both lower endpoints reach or exceed `9/10`. Refute it when either defined upper endpoint is below `9/10`. Apply refutation first. If no refutation exists and either metric is unavailable, the result is unavailable. Otherwise, support when both lower bounds reach threshold and report indeterminate in every other case. Equality at exactly `9/10` meets that endpoint. Use integer cross-multiplication. A valid empty prediction has unavailable precision and recall zero when known positives exist. With no known positives, recall is unavailable. Partial, failed, missing, or invalid rows have no primary verdict and retain diagnostics. Do not select or replace retries.

Keep GCC development evidence and authored archival fixtures out of held-out evaluation. Do not use held-out results to select policy, thresholds, adapters, or rows. A version change creates a new immutable protocol and requires a decision before new held-out access. No production acceptance criterion changes under this protocol.
