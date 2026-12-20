# Call-pair hand controls v1

These authored examples test the [`cpe-v1` protocol](call-pair-evaluation-v1.md)
for [#2122](https://github.com/minsago-elite/decomp_thing/issues/2122).
They use the [literal inputs](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7887412568)
and the [final ruling](https://github.com/minsago-elite/decomp_thing/issues/2122#issuecomment-7888221673).
Evidence conditions are stipulated for arithmetic checks. No project
measurement or production admission follows from them.

## Two raw populations

Write `XY` for caller `X` and exact target start `Y`. The verified starts
are `A=0x100`, `B=0x200`, `C=0x300` and `D=0x400`. Thus `F={A,B,C,D}`
and `Ω` has 16 pairs including self-pairs. The columns below give separate
site lists keyed by instruction RVA. Prediction addresses are claims.
A dash means no record on that side of the complete fixture.

| RVA | Complete reference | Frozen prediction | Disposition |
| --- | --- | --- | --- |
| `0x100` | AB | AB | First AB site |
| `0x105` | AB | AB | Second AB site on each side |
| `0x10a` | AB | AC | Third AB site in the reference, wrong predicted target |
| `0x200` | BC | BC | Visible from I |
| `0x205` | BA | BA | Hidden hit until II |
| `0x20a` | BD | — | Hidden miss until III |
| `0x20f` | — | BB | Eligible self-call claim, spurious in the complete listing |
| `0x300` | — | C→`0x301` | Interior target, ineligible for the pair view |
| `0x400` | DB | — | Entire function D missed by recovery |

- **Reference.** Seven ordinary direct sites, zero excluded, five distinct
  pairs `{AB,BC,BA,BD,DB}` after collapsing two extra AB sites. C has no
  calls. A, B and D are the three callers with a positive at closure.
- **Recovery.** Seven records, six distinct raw endpoint keys. Retain
  C→`0x301` in the [site ledger](../structural-call-population-v1.md).
  Removing that one claim from the pair view leaves six eligible sites.
  The repeated AB accounts for one extra site, so `P={AB,AC,BC,BA,BB}`
  and `p=5`. Only A and B have eligible claims. D stays in `F` on both
  axes. Neither BD nor DB is predicted.

There are no ledger owner exclusions on either side. Both raw populations
are fully specified here. The masks below limit reference evidence, never
the number of frozen predictions.

The wrong site at `0x10a` alone cannot rule out AC elsewhere. Complete
A evidence proves AC absent here. Conversely, a separate verified A→C site
would make AC a pair hit while the wrong site would remain contradicted.

## Evidence schedule

A, C and D meet all three [absence conditions](call-pair-evaluation-v1.md#evidence-for-a-pair)
from the start. Each visible positive has individual typed DWARF,
linkage, ownership and independent instruction evidence. Each step
retains earlier evidence. Recovery stays frozen.

| Row | Newly visible evidence | Visible positive sites | `K` |
| --- | --- | ---: | --- |
| I | Three AB sites, BC and DB | 5 | {AB,BC,DB} |
| II | BA | 6 | {AB,BC,DB,BA} |
| III | BD | 7 | {AB,BC,DB,BA,BD} |
| IV | Complete B evidence, including all-calls accounting | 7 | {AB,BC,DB,BA,BD} |

**Input 1** withholds exhaustive ownership and full stable byte coverage
for B through III. Its disclosed individual sites remain verifiable.
Neither absence rule can prove a B negative until IV.

**Input 2** provides independently established exhaustive ownership and
stable final bytes for **all four callers throughout**. The complete sets
of possible internal targets from the encoding search are `A:{B}`,
`B:{A,C,D}`, `C:{}` and `D:{B}`. Input 1 has the same sets for A, C and D
throughout and for B only at IV. In both inputs B's all-calls evidence
is hidden until IV. A candidate window cannot establish a positive.
In particular the BA and BD candidates leave their labels unknown until
their respective site evidence arrives.

## Primary results for both inputs

These results also apply to relaxed absence on input 1. The
[six-cell partition](call-pair-evaluation-v1.md#counts-and-identification-bounds)
has the same confirmed negative nonclaims in every row of both inputs,
`N ∖ P = {AA,AD,CA,CB,CC,CD,DA,DC,DD}`, so `q=9`.
Together the next five columns and these nine pairs exhaust `Ω`.

| Row | Hits | Demonstrated errors | Unknown claims | Known misses | Unknown nonclaims |
| --- | --- | --- | --- | --- | --- |
| I | {AB,BC} | {AC} | {BA,BB} | {DB} | {BD} |
| II | {AB,BC,BA} | {AC} | {BB} | {DB} | {BD} |
| III | {AB,BC,BA} | {AC} | {BB} | {DB,BD} | ∅ |
| IV | {AB,BC,BA} | {AC,BB} | ∅ | {DB,BD} | ∅ |

| Row | `(h,f,u,m,v)` | `p` | `k` | Known claims | Precision | Known recall | Full recall |
| --- | --- | ---: | ---: | --- | --- | --- | --- |
| I | (2,1,2,1,1) | 5 | 3 | 3/5 | [2/5,4/5] | 2/3 | [2/4,4/5] |
| II | (3,1,1,1,1) | 5 | 4 | 4/5 | [3/5,4/5] | 3/4 | [3/5,4/5] |
| III | (3,1,1,2,0) | 5 | 5 | 4/5 | [3/5,4/5] | 3/5 | [3/5,4/6] |
| IV | (3,2,0,2,0) | 5 | 5 | 5/5 | 3/5 | 3/5 | 3/5 |

In I, `5+1+9+1=16`. Making only BD true among the unknowns yields two
hits in four positives. Making only BA and BB true yields four hits in
five positives. Revealing BA in II adds a hit. Revealing BD in III adds a
miss. Even with seven visible sites, BB remains unknown until IV.

## Relaxed results for input 2

Dropping only B's all-calls requirement proves **BB** absent in I–III.
It is the only new negative. Move it from unknown claims to demonstrated
errors. Positive evidence and the nine confirmed negative nonclaims stay
fixed. IV matches the primary result.

| Row | Hits | Demonstrated errors | Unknown claims | Known misses | Unknown nonclaims |
| --- | --- | --- | --- | --- | --- |
| I | {AB,BC} | {AC,BB} | {BA} | {DB} | {BD} |
| II | {AB,BC,BA} | {AC,BB} | ∅ | {DB} | {BD} |
| III | {AB,BC,BA} | {AC,BB} | ∅ | {DB,BD} | ∅ |
| IV | {AB,BC,BA} | {AC,BB} | ∅ | {DB,BD} | ∅ |

| Row | `(h,f,u,m,v)` | `p` | `k` | Known claims | Precision | Known recall | Full recall |
| --- | --- | ---: | ---: | --- | --- | --- | --- |
| I | (2,2,1,1,1) | 5 | 3 | 4/5 | [2/5,3/5] | 2/3 | [2/4,3/4] |
| II | (3,2,0,1,1) | 5 | 4 | 5/5 | 3/5 | 3/4 | [3/5,3/4] |
| III | (3,2,0,2,0) | 5 | 5 | 5/5 | 3/5 | 3/5 | 3/5 |
| IV | (3,2,0,2,0) | 5 | 5 | 5/5 | 3/5 | 3/5 | 3/5 |

In relaxed II all claims have labels, but B still has one unknown
outgoing pair, BD. Its truth changes recall alone. Thus the number of
callers with unknown claims is zero while one caller has an unknown pair.

Both tables refute the joint target in every row since the precision upper
endpoint never exceeds `4/5`. To check by hand, choose every subset of the unknown
claims and nonclaims. There are 8, 4, 2 and 1 completions down the primary
table and 4, 2, 1 and 1 down this table.

## Complete callers and abstention

Apply the [first-endpoint restriction](call-pair-evaluation-v1.md#comparisons-at-fixed-predictions)
to both sides. While B has any unknown outgoing pair, `L={A,C,D}`.
The restricted view retains three callers and 12 opportunities, dropping
one caller and four opportunities. It keeps `P_L={AB,AC}` and
`K_L={AB,DB}`. B remains an eligible **callee** and D still contributes
a miss. The three dropped predictions are BC, BA and BB. At site level
the restriction keeps all three eligible A claims and the four visible
reference sites owned by A or D. The interior C claim remains ineligible.

| Scope | Retained / dropped predictions | Retained / dropped positives | Dropped positives |
| --- | --- | --- | --- |
| B open in I | 2 / 3 | 2 / 1 | BC |
| B open in II | 2 / 3 | 2 / 2 | BC, BA |
| B open in III | 2 / 3 | 2 / 3 | BC, BA, BD |
| All callers complete | 5 / 0 | 5 / 0 | None |

The open rows give `(h_L,f_L,u_L,m_L,v_L)=(1,1,0,1,0)` and `q_L=9`.
Restricted precision and recall are each `1/2`. For full-population
abstention, only AB and AC retain labels among **five** claims, giving
`[1/5,(5−1)/5]=[1/5,4/5]`.

B enters `L` in primary IV and input 1 relaxed IV, but in input 2
relaxed III. From then on `L=F`, all 16 opportunities remain and none
drop. The tuple is `(3,2,0,2,0)`, `q_L=9` and both restricted scores
are `3/5`. Full abstention also gives `[3/5,(5−2)/5]=[3/5,3/5]`.

## Imputation and additional positives

Assume all unknown pairs absent on the original 16 opportunities.
The two inputs share the same imputed scores. The error counts below
separate proof from imputation, leaving both evidence tables intact.

| Row | Primary `f+u` | Input 2 relaxed `f+u` | Imputed precision | Imputed recall |
| --- | --- | --- | --- | --- |
| I | 1+2=3 | 2+1=3 | 2/5 | 2/3 |
| II | 1+1=2 | 2+0=2 | 3/5 | 3/4 |
| III | 1+1=2 | 2+0=2 | 3/5 | 3/5 |
| IV | 2+0=2 | 2+0=2 | 3/5 | 3/5 |

In primary I only AC is a demonstrated error. BA and BB are imputed
errors. Under input 2 relaxed I, BB is demonstrated too. Only BA is
imputed. In both cases the assumption also sets unpredicted BD absent.

Separately start from primary I and supply common, independently
adjudicated `W ⊆ U`. Keep `p=5`, `q=9` and `N` fixed.

| `W` | `(h,f,u,m,v)` | `k` | Precision | Known recall | Full recall |
| --- | --- | ---: | --- | --- | --- |
| {BA} | (3,1,1,1,1) | 4 | [3/5,4/5] | 3/4 | [3/5,4/5] |
| {BD} | (2,1,2,2,0) | 4 | [2/5,4/5] | 2/4 | [2/4,4/6] |
| {BA,BD} | (3,1,1,2,0) | 5 | [3/5,4/5] | 3/5 | [3/5,4/6] |

BA adds a hit and BD adds a miss. None of these additions settles BB.

**Consensus check.** Give a second tool the same predictions in primary I.
BA stays unknown. With a common truth assignment both paired differences
are exactly zero in all eight completions, even though each tool has wide
bounds. A shared decoder reporting BA alone also leaves the row unchanged.
A shared-decoder claim of AC conflicts with primary I. Record it separately
and withhold affected support until independently resolved.

## All B positives hidden

As a separate variant of **input 1**, hide BC as well as BA and BD while B
is open. Only the three AB sites and the DB site remain visible.
`K={AB,DB}`, `U={BA,BB,BC,BD}` and the frozen predictions are unchanged.
AB is a hit, AC a demonstrated error, BA, BB and BC unknown claims, DB a
miss and BD an unknown nonclaim. With `q=9`, the tuple `(1,1,3,1,1)`
gives `p=5` and `k=2`. The 16 completions yield precision `[1/5,4/5]`
and full recall `[1/3,4/5]`. Known recall is `1/2`. The upper precision
bound refutes the target. The complete-caller comparison is unchanged.

## Evidence checks

| Authored variation | Expected disposition |
| --- | --- |
| A return PC equals the next function start | Preserve the typed return PC. Only an independent one-to-one oracle mapping can connect it to the call instruction. Subtraction and endpoint agreement give no site. |
| A possible encoding targets an entry with no site proof | No positive. The candidate blocks absence for that target. |
| A compiler claims completeness but omits a relevant call | The omission cannot establish absence. Reopen dependent proofs and retain the conflict. |
| An unassigned gap or cold fragment might belong to the caller | Exhaustive ownership fails for both absence rules. |
| A relocation is uncertain or an encoding unsupported | Withhold affected instruction and absence proofs. |
| A proven alias shares a start, while a clone has its own | Count the shared start once and the clone separately. |
| Tail-only transfer, import, PLT forwarding or indirect call | Retain the site and reason separately, with no ordinary direct internal pair from that transfer. |
| Incompatible transfer semantics across tools | Retain raw counts and withhold the incompatible comparison. |
| Two reviewers agree without independent evidence, disagree or abstain | Retain unresolved. Agreement alone supplies no label. |
| The reference both proves and excludes a pair | Mark the pair unknown, remove dependent closure and preserve original and revised counts. |

## Row and family decisions

Apply the [integer threshold rules](call-pair-evaluation-v1.md#joint-90-decision).
The first case keeps the five visible sites of primary I and uses a successful empty output.
The next two use one possible self-pair with unknown truth. The remaining
examples stipulate 16 opportunities. For rows 2–7 assume one
reference site per known positive and one prediction site per claim,
with no repeats or projection exclusions.

| Valid complete row | `(h,f,u,m,v)` | `p` | `k` | `q` | Precision | Known recall | Full recall | Joint decision |
| --- | --- | ---: | ---: | ---: | --- | --- | --- | --- |
| Empty output, three known positives | (0,0,0,3,3) | 0 | 3 | 10 | null | 0/3 | [0/6,0/3] | Refuted by recall |
| Empty output, no known positives | (0,0,0,0,1) | 0 | 0 | 0 | null | null | null | Unavailable |
| One unknown prediction, no known positives | (0,0,1,0,0) | 1 | 0 | 0 | [0/1,1/1] | null | null | Unavailable |
| Both lower bounds equal threshold | (9,1,0,1,0) | 10 | 10 | 5 | 9/10 | 9/10 | 9/10 | Supported |
| Precision upper bound equals threshold | (8,1,1,0,0) | 10 | 8 | 6 | [8/10,9/10] | 8/8 | [8/8,9/9] | Indeterminate |
| Precision straddles threshold | (8,0,2,0,0) | 10 | 8 | 6 | [8/10,10/10] | 8/8 | [8/8,10/10] | Indeterminate |
| Precision below threshold | (8,2,0,0,0) | 10 | 8 | 6 | 8/10 | 8/8 | 8/8 | Refuted |

For equality, `10×9 = 9×10`. An upper bound at equality prevents a
refutation on that metric but cannot alone establish support.

| Scheduled event | Required record and outcome |
| --- | --- |
| Interrupted capture with a usable prefix | Partial. Retain the prefix as diagnostics. |
| Worker fails without a completed output | Failed. Retain the failure log. |
| Output arrives with the wrong model or a mismatched twin | Invalid. Retain the failed binding and evidence. |
| Scheduled build or capture never arrives | Missing. Retain the planned member and reason. |

All four states have null primary metrics and verdicts. None counts as a
successful empty output. In a two-member family with one supported and
one missing row, record one of each and report incomplete. Replacing the
supported row with a decisive refutation gives one refuted and one missing,
so the family is refuted. The same rule applies to the panel.
