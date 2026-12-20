# Call-pair hand controls v1

These authored controls accompany [call-pair evaluation protocol v1](call-pair-evaluation-v1.md) for [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122). They check arithmetic and record handling. They are not evidence validation, project measurements, or held-out data. They do not alter the [site ledger](../structural-call-population-v1.md).

The literals and initial arithmetic follow the [control record](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887412568). The resolved decisions follow the [final ruling](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888221673). The companion protocol retains the original proposals as separately attributed records.

## One complete listing and frozen predictions

The starts are `A=0x100`, `B=0x200`, `C=0x300`, and `D=0x400`. The listing has `A→B` at `0x100`, `0x105`, and `0x10a`; `B→C` at `0x200`; `B→A` at `0x205`; `B→D` at `0x20a`; and `D→B` at `0x400`. C has no calls. There are seven sites, one repeated pair, one excluded claim, and five true pairs.

The frozen tool sites are `AB` at `0x100` and `0x105`, `AC` at `0x10a`, `BC` at `0x200`, `BA` at `0x205`, `BB` at `0x20f`, and `C→0x301` at `0x300`. Thus there are seven records and six distinct raw keys. The eligible predicted pair set is `P={AB,AC,BC,BA,BB}`. The interior target `0x301` is excluded from pair scoring and retained in the site ledger. The complete truth set is `{AB,BC,BA,BD,DB}`. The `AC` site is wrong, but that site alone cannot disprove the pair because another site might call C. Complete A evidence establishes that no such site exists.

## Primary evidence trace

In the first input, A, C, and D are complete from the start. B's exhaustive ownership and full byte evidence are withheld until IV. Every positive below comes from newly disclosed individual site evidence, including linkage and ownership. Stable bytes alone never establish a positive. A excludes `AC` in every row, and this has no bearing on `BA`.

The membership sets below partition the five predictions and two unpredicted true pairs. `h` is known-hit predictions, `f` proven-false predictions, `u` unknown predictions, `m` known positive misses, and `v` unknown nonpredictions. `k=h+m`.

| Row | Known hits h | Proven false f | Unknown predictions u | Known misses m | Unknown nonpredictions v | k |
| --- | --- | --- | --- | --- | --- | ---: |
| I | {AB,BC} | {AC} | {BA,BB} | {DB} | {BD} | 3 |
| II | {AB,BC,BA} | {AC} | {BB} | {DB} | {BD} | 4 |
| III | {AB,BC,BA} | {AC} | {BB} | {DB,BD} | ∅ | 5 |
| IV | {AB,BC,BA} | {AC,BB} | ∅ | {DB,BD} | ∅ | 5 |

The corresponding `(h,f,u,m,v)` tuples are I `(2,1,2,1,1)`, II `(3,1,1,1,1)`, III `(3,1,1,2,0)`, and IV `(3,2,0,2,0)`. Since `p=h+f+u=5` throughout, the primary precision intervals are respectively `[2/5,4/5]`, `[3/5,4/5]`, `[3/5,4/5]`, and `3/5`. Known-positive recall is respectively `2/3`, `3/4`, `3/5`, and `3/5`. Full recall is `[2/4,4/5]`, `[3/5,4/5]`, `[3/5,4/6]`, and `3/5`.

The relaxed rule drops only all-calls completeness from the negative proof. In this first input, B lacks exhaustive ownership and full byte evidence through III, so the relaxed results are identical to primary in all four rows. No B pair is negatively classified from incomplete evidence.

At I, imputing every unknown prediction false gives three assumed errors in total: one demonstrated error, `AC`, and two imputed errors, `BA` and `BB`. Imputed precision is `2/5`; known recall remains `2/3`. The errors are not all demonstrated.

## Complete-caller and masking checks

For the complete-caller comparison in I–III, `L={A,C,D}`. Restriction uses the first endpoint only on predictions and truth. It retains predictions `AB` and `AC`, and true pairs `AB` and `DB`. The tuple is `(1,1,0,1,0)`, precision and recall are both `1/2`, and full recall is `1/2`. The `L×F` pair scope also contains self-pairs. In IV, B is complete and the complete caller set is `{A,B,C,D}`.

A separate masking check hides every B positive, leaving known positives `{AB,DB}`. The four B pairs `BA`, `BB`, `BC`, and `BD` are unknown. Its tuple is `(1,1,3,1,1)`, precision is `[1/5,4/5]`, known recall is `1/2`, and full recall is `[1/3,4/5]`. This is distinct from the primary mask, where `BC` is visible.

## Second input: B ownership and bytes known from I

In this input, ownership and stable bytes for all callers, including B, are known from I. Only B's all-calls completeness remains withheld until IV. Positive reveals and primary tuples match the first input. The relaxed rule proves `BB` false in I–III, so it moves only `BB` from `u` to `f`.

| Row | Primary `(h,f,u,m,v)` | Relaxed `(h,f,u,m,v)` | Primary k | Relaxed k |
| --- | --- | --- | ---: | ---: |
| I | `(2,1,2,1,1)` | `(2,2,1,1,1)` | 3 | 3 |
| II | `(3,1,1,1,1)` | `(3,2,0,1,1)` | 4 | 4 |
| III | `(3,1,1,2,0)` | `(3,2,0,2,0)` | 5 | 5 |
| IV | `(3,2,0,2,0)` | `(3,2,0,2,0)` | 5 | 5 |

The relaxed imputation at I has one imputed error, `BA`, and two proven false predictions, `AC` and `BB`. B closes in relaxed III and primary IV. No other membership changes between the inputs.

## Site, closure, and evidence cases

| Case | Expected handling |
| --- | --- |
| Two tools agree on a pair but neither has individual site evidence | The pair remains unknown. Agreement creates no evidence. |
| A wrong `AC` site exists, and a distinct valid `A→C` site exists elsewhere | `AC` is a pair hit. A wrong site alone does not settle pair truth. |
| Return address equals the next function boundary | Retain it as a typed return PC. It does not identify an instruction by subtraction. |
| Bare return PC with no typed instruction mapping | Site remains unknown. Endpoint agreement and subtraction establish nothing. |
| Possible call-window bytes | They establish neither a positive nor, without the full negative proof, an absence. |
| Compiler omits a call-site record | Omission is not absence. A negative needs the applicable independent completeness and byte evidence. |
| Unowned gap or possible cold fragment | Exhaustive ownership fails. Dependent absence claims remain unknown. |
| Shared-decoder conflict | Flag the row and withhold affected support pending independent resolution. |
| Relocation uncertainty | Stable destination is unproven. Affected positive and dependent negative claims remain unknown. |
| Alias at one shared start | Collapse aliases to one identity. Distinct starts, including clones, remain distinct. |
| Tail-only transfer | Retain as a separate site category outside ordinary direct-call pairs. |
| PLT, thunk forwarding, or import | Retain separately. Do not remap silently into the estimand. |
| Two blinded reviewers agree | Record their same-build evidence and agreement. Resolve only if the evidence contract is met. |
| Reviewers disagree or one abstains | Retain unresolved. Do not impute from a sample or majority. |
| Valid empty prediction with known positives | Precision is unavailable because `p=0`. Recall is zero when `k>0`, so `0/3` refutes the target. |
| Valid empty prediction with tuple `(0,0,1,0,0)` | Recall is unavailable because `k=0`. Precision is `[0,1]`; result is unavailable. |
| Partial, failed, missing, or invalid row | Primary metrics and verdict are null. Keep diagnostics and the failure reason. Never replace it with a retry. |
| Missing planned panel member | A decisive valid refutation still refutes. Otherwise missingness makes the panel incomplete. |
| Endpoint exactly `9/10` | It meets the endpoint threshold. Both lower endpoints must reach it for support. |
| Tuple `(9,1,0,1,0)` | Precision `9/10`, recall `9/10`; supported. |
| Tuple `(8,0,2,0,0)` | Precision `[4/5,1]`, recall `1`; precision straddles the threshold, so the result is indeterminate. |
| Tuple `(8,2,0,0,0)` | Precision `4/5` and recall `1`; the precision upper bound is below threshold, so refuted. |
| All A, B, C, and D callers complete | Each has a classified outgoing scope. Every valid complete row refutes because precision is at most `3/5`. |

These controls are authored arithmetic and evidence examples. They establish no real project's evidence validity, tool accuracy, or corpus result.
