# Call-pair hand controls v1

These authored, hand-checkable controls accompany [call-pair evaluation protocol v1](call-pair-evaluation-v1.md) for [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122). They demonstrate arithmetic and record handling only. They are not evidence validation, project measurements, or held-out data. They do not alter the [site ledger](../structural-call-population-v1.md).

The raw inputs and initial arithmetic below are from the [literal control record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887412568). The initial proposal was then independently checked and discussed in [Astra's record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887498266) and [Fable's record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887964885). The resolved dispositions are from the [final ruling](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888221673). Those records are retained as distinct attributed decisions in the companion protocol.

## Complete toy listing and raw predictions

The complete toy starts are `A=0x100`, `B=0x200`, `C=0x300`, and `D=0x400`. The listing has calls `A→B` at `0x100`, `0x105`, and `0x10a`. `B→C` at `0x200`, `B→A` at `0x205`, `B→D` at `0x20a`. and `D→B` at `0x400`. Caller C has no calls. There are seven raw sites and five true directed pairs: `{AB, BC, BA, BD, DB}`.

Frozen tool records are `AB`, `AB`, `AC`, `BC`, `BA`, `BB`, and `C→0x301`. The tool also misses caller D as a function, which remains in the independent function set. The seven raw records have six distinct raw keys because `AB` repeats once. The interior target `0x301` is ineligible as a function-start pair and remains in the site ledger. Five distinct eligible claims remain: `P={AB, AC, BC, BA, BB}`. `AC` is a wrong target at one site, but that alone cannot disprove the pair if another site might call C. In this fixture, the complete A listing does disprove AC. `BB` is spurious. There is one duplicate and one ineligible claim.

## BC-visible mask and closed-caller control

Under the literal initial mask, visible known positives are `{AB, BC, DB}`. B has visible BC evidence, but is not closed. The original primary arithmetic from the literal record is:

| Evidence state | `(h,f,u,m,v)` | Precision | Known recall | Full recall |
| --- | --- | --- | --- | --- |
| BC visible, B open | (2,1,2,1,1) | 2/5–4/5 | 2/3 | 2/4–4/5 |
| Same evidence, unknown predictions imputed false | (2,1,2,1,1) | 2/5 imputed | 2/3 | 2/4–4/5 from evidence |
| Closed callers `L={A,C,D}` | (1,1,0,1,0) | 1/2 | 1/2 | 1/2 |
| Reveal BA | (3,1,1,1,1) | 3/5–4/5 | 3/4 | 3/5–4/5 |
| Reveal BD, B still open | (3,1,1,2,0) | 3/5–4/5 | 3/5 | 3/5–4/6 |
| Full listing, B closed | (3,2,0,2,0) | 3/5 | 3/5 | 3/5 |

These are the originally proposed control classifications and arithmetic. They are retained for an exact hand trace. they do not replace the stricter resolved evidence criteria below. In particular, the initial table treats AC and BA as unknown because one wrong site alone does not rule out another site for the same pair. The complete A listing does rule them out. The known-positive reveals correct the hidden BA hit and expose the BD miss. The closed-caller row restricts the first endpoint only.

For the resolved primary evidence view, complete A evidence proves AC absent. B is not closed and lacks the stable-byte evidence in this first input, so BA and BB remain unknown. AB and BC are hits, AC is false, DB is a known miss, and BD is unknown. Thus `(h,f,u,m,v)=(2,1,2,1,1)`, `p=5`, and `k=3`. Precision is `[2/5,4/5]`, known recall `2/3`, and full recall `[2/4,4/5]`.

The relaxed view drops only all-calls completeness. For this mask its membership is also `h=2, f=2, u=1, m=1, v=1`, so precision is `[2/5,3/5]` and full recall `[2/4,3/4]`. Keep the original and resolved tables distinct as the former is a literal input trace and the latter applies the final protocol.

With B closed, `L={A,B,C,D}` and the full listing proves all pair memberships. The complete-caller restriction uses the first endpoint only, so it includes every caller in this control. It records three hits (`AB`, `BC`, `BA`), two false predictions (`AC`, `BB`), and two misses (`BD`, `DB`). Precision and recall are both `3/5`.

For a separate closed-caller illustration with `L={A,C,D}`, the scope is `L × F`. It retains predicted `AB` and `AC`. known positive `AB` and `DB`. and excludes B-origin pairs because B is not a complete caller. Here `h=1,f=1,u=0,m=1,v=0`, so precision, known recall, and full recall are each `1/2`. Restriction is on the first endpoint on both prediction and reference sides.

## B bytes available while compiler closure is withheld

This second input makes B ownership and stable bytes available, while withholding the compiler completeness attribute until IV. The candidates and memberships below preserve the ruling's relaxed tuples. Candidate set means the visible candidate pairs for that caller under the stated evidence. “No BB candidate” means complete stable bytes show no admissible direct-call encoding for `B→B`. it does not alone establish exhaustive call accounting.

| State | Candidate sets | Primary `(h,f,u,m,v)` | Primary precision | Primary full recall | Relaxed `(h,f,u,m,v)` | Relaxed precision | Relaxed full recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| I, before B stable bytes | A:{B}, B:{A,C,D}, C:{}, D:{B} | (2,1,2,1,1) | 2/5–4/5 | 2/4–4/5 | (2,2,1,1,1) | 2/5–3/5 | 2/4–3/4 |
| II, stable B bytes, closure hidden | A:{B}, B:{A,C,D}, C:{}, D:{B} | (3,1,1,1,1) | 3/5–4/5 | 3/5–4/5 | (3,2,0,1,1) | 3/5 | 3/5–3/4 |
| III, stable B bytes and no BB candidate, closure hidden | A:{B}, B:{A,C,D}, C:{}, D:{B} | (3,1,1,2,0) | 3/5–4/5 | 3/5–4/6 | (3,2,0,2,0) | 3/5 | 3/5 |
| IV, same bytes plus all-calls closure | A:{B}, B:{A,C,D}, C:{}, D:{B} | (3,2,0,2,0) | 3/5 | 3/5 | (3,2,0,2,0) | 3/5 | 3/5 |

The membership trace is explicit. The seven raw prediction records retain one repeated AB and one ineligible interior target, leaving `P={AB,AC,BC,BA,BB}`. The independent truth pairs are `{AB,BC,BA,BD,DB}`. At I, known positives are `{AB,BC,DB}`. AB and BC are hits, AC is a proven false prediction, BA and BB are unknown, DB is a miss, and BD is unknown. This gives the primary `(2,1,2,1,1)` and relaxed `(2,2,1,1,1)`. At II, BA becomes an additional known positive, producing three hits and one known miss. BD remains unknown. Stable B bytes establish BA and eliminate its unknown status, while all-calls completeness is still withheld. At III, stable bytes establish BB false and BD as a known miss, so the primary is `(3,1,1,2,0)` and relaxed is `(3,2,0,2,0)`. At IV completeness is disclosed, and primary gains the BB absence, matching relaxed `(3,2,0,2,0)`. The complete-caller restriction includes B in the primary view from IV and in the relaxed view from III.

## Additional witness, imputation, and site-versus-pair checks

Revealing `BA` in the initial mask adds a known hit. Adding `BD` as an independently established positive exposes a miss because BD is not predicted. Keep the additional-positive-witness view separate and common to tools. If unknown predictions are imputed false in the initial classification, the imputed error count is `f+u=3`. only two false claims are proven, and the third error is an imputation. Never label the unknown BB claim as established false before its evidence arrives.

The wrong-target `AC` record concerns a site, whereas the scored object is the pair. A different valid A→C site could make AC a real pair. Only complete A evidence in this fixture proves no such pair exists. `C→0x301` is an ineligible endpoint claim and remains in the raw site census with its reason. The duplicate AB is retained as a second raw site reference and collapsed only in the pair view. The control therefore has raw count 7, one duplicate, one ineligible claim, and five eligible distinct claims.

## Edge-case expected outcomes

| Case | Expected handling |
| --- | --- |
| Return address exactly at the next function boundary | Preserve it as a typed return PC. It does not by itself identify a call instruction or establish a pair. |
| Bare return PC with no typed instruction mapping | Unknown site evidence. no positive or negative follows from subtraction or endpoint agreement. |
| Coincidental bytes in a possible call window | No positive. Without the full negative proof, no absence either. |
| Compiler omits an ordinary call-site record | Missing record is not absence. No negative unless independent all-calls completeness and the other primary conditions hold. |
| Unowned gap or possible cold fragment | Caller is not exhaustively owned. dependent absence proof fails and affected memberships remain unknown. |
| Shared-decoder conflict | Flag row and withhold affected support until independent resolution. do not turn conflict into a negative. |
| Relocation uncertainty | Stable encoded destination is not established. affected positive and dependent absence claims remain unknown. |
| Proven alias at a shared start | Collapse aliases to one identity. Distinct starts, including clones, remain separate. |
| Tail-only transfer | Retain as a separate site category. do not count as an ordinary direct-call pair. |
| PLT or thunk forwarding and import | Retain separately from internal-start pairs. do not silently remap into the estimand. |
| Two blinded reviewers agree on same-build evidence | Record agreement and the evidence. Resolve only if the evidence contract is met. |
| Reviewers disagree or either abstains | Retain unresolved. do not impute from a sample or majority outside the specified rule. |
| Valid empty prediction with known positives | Precision unavailable because `p=0`. recall is zero when `k>0`. |
| Valid empty prediction with `k=0` | Precision and recall unavailable. it cannot support recall. |
| Partial, failed, missing, or invalid row | No primary metric or verdict. retain diagnostics and failure reason. Never replace with a retry. |
| Missing family row | Retain as missing. Panel support requires every planned member. absent a decisive refutation, report incompleteness or indeterminacy. |
| Defined endpoint exactly `9/10` | It reaches the threshold using integer comparison. Support still requires both lower endpoints to reach it. |
| Interval straddles `9/10` | Indeterminate unless another defined upper endpoint is below the threshold and refutes the joint target. |
| Defined upper endpoint below `9/10` | Refute the joint target for that valid complete row. |

All controls here are author-defined arithmetic and evidence examples. They establish no real project's evidence validity, tool accuracy, or corpus-level result.
