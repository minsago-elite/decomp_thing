# Historical GCC call-pair review: source audit and bounded design

**For #2145, under the decision recorded in [#2123 comment 7891697223](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7891697223).** This is a source audit and a proposed diagnostic design. It records no new pair observation, label, score, verdict, W, selection, commitment, packet, or reviewer result. Historical v2 remains unchanged. The `cpe-v1` reference sets and metrics remain withheld.

## 1. Pinned inputs and reproducible source audit

The retained replay inventory is v1 at study snapshot `b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d`, tree `658f7153e6010890f9c390fa354a04459051c116`. It pins 55 relative paths / 51,184,548 stored bytes; stored and decoded commitments are checked where applicable. The stripped twin is 2,349,296 bytes, SHA-256 `3c0cfef73a02b06b40456e89d9d9e33727144c2f473b8b7256b361a7699d48a4`; the rich twin is 20,713,760 bytes, SHA-256 `8009c7cfc4f66017aa932d86a6d4ec7f374e6ab7a01b3ef5ab3d2fcc78c2378b`. Inventory details and handling limits are in the [replay inventory](../../benchmarks/call-pairs/replay/inventory.json) and [inventory instructions](../../benchmarks/call-pairs/replay/README.md).

The historical scoring model is 7,634,939 bytes, SHA-256 `0c6814473ef9e05d5b9f77c3fea837bc16e0812c4bb0c2e273bd5d695736f379`. Its binding identifies a 136,177-byte full-mode exporter digest `854b7635c28dcb226e0fbe24b879c2f377c6b682496131254a985270dfc4fd29` and receipt-lineage digest `d74f6e5c58a94c3f36ad3c29f03cd00d41493412086cee3b40db4d1c03dc58c5`. The distinct selected-function replay model has decoded digest `0c8f89f9346782f4bcc9ee4d421200aa7ba29122ce762eb4b267b64b0496d1c1`; it is not a substitute. Historical model capture identification exists, but its exporter source commit/tree and host resource envelope do not. Its qualification says the driver capture is incomplete.

The machine-call component is a separate capture from source commit `98597c5f1c2c5865d75a1338761af1715bc8ce77`, tree `7dc2316e9f0d8d4a014feed10e4a0892c3ec7af5`. Its compressed report decodes to 19,116,784 bytes, SHA-256 `d9afc3bbdfff322e5d1112d77a7dce23c033d05642ff1cb03e934660a7a3110e`. Its component verifier binds its request, report, inputs, source blobs and Git trees. This supports the recorded positive-witness capture, not absence completeness. Its JAR digest is a build observation, not source-to-binary attestation; producer JVM version and peak memory are unverified. The optional external component has distinct producer identity `47de7b184b61306d1e45276888619d34247101b7`, tree `2ad2f0da5a6941418ed44fe0a4c8abceca5dde8e`; it is not evidence for internal call-pair labels.

Reproduction from repository root on Linux x86-64 (all scratch/cache paths remain under ignored `build/`):

```sh
mkdir -p build/tmp build/cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache" GH_PAGER=cat PAGER=cat PYTHONDONTWRITEBYTECODE=1
python3 -B benchmarks/call-pairs/replay/verify_inventory.py
python3 -B scripts/verify-machine-call-component-evidence.py oracle/gcc/16.2.0/machine-call-component-v1/evidence.json
python3 -B oracle/gcc/call_pair_development.py --output build/call-pair-audit.json
```

Observed here: 55 inventory file commitments passed; study, machine and external Git objects were available; the component check reported 15,376 call sites and 11,174 positive internal sites; the historical replay reproduced 8,905 recovered pairs = 5,536 matched + 1,358 unknown + 0 fabricated + 2,011 excluded, 6,894 eligible, no missing known positives, and ten tail-marked reference pairs. Machine evidence reproduced 3,430 roots, 15,376 sites = 11,174 positive internal sites (6,417 distinct pairs) + 4,202 unresolved. The report was 2,065,369 bytes, SHA-256 `dcd2534135b191d9f2d21153ac80e8193affb2c60b90ce917c9c44be9fd05af9`; measurement digest `c3af1aeff305184188201c64af3561f23332e02caac3dc011b53a1251865e772`. Object presence is local availability, not provenance authentication beyond the verifier's stated checks.

### Independent typed-coordinate count

Both readers operated on the pinned rich twin. `python3 -B -c 'import elftools; print(elftools.__version__)'` reported pyelftools 0.33; `readelf --version` reported GNU readelf 2.47.0. The pyelftools reader iterated every compilation unit and DIE, counted only `DW_TAG_call_site` and `DW_TAG_GNU_call_site`, and counted attributes on those DIEs. The independent GNU reader counted call-site DIE headings and the typed attribute names in `readelf --debug-dump=info` output. Reproducible reader commands:

```sh
python3 -B -c 'from elftools.elf.elffile import ELFFile; import elftools; d=ELFFile(open("oracle/gcc/16.2.0/artifacts/gcc-driver.full","rb")).get_dwarf_info(); ds=[x for cu in d.iter_CUs() for x in cu.iter_DIEs() if x.tag in {"DW_TAG_call_site","DW_TAG_GNU_call_site"}]; print("pyelftools %s: sites=%d return_pc=%d call_pc=%d tail=%d" % (elftools.__version__,len(ds),sum("DW_AT_call_return_pc" in x.attributes for x in ds),sum("DW_AT_call_pc" in x.attributes for x in ds),sum(any(k in x.attributes and x.attributes[k].value for k in ("DW_AT_call_tail_call","DW_AT_GNU_tail_call")) for x in ds)))'
python3 -B -c 'import re,subprocess; s=subprocess.check_output(["readelf","--debug-dump=info","oracle/gcc/16.2.0/artifacts/gcc-driver.full"],text=True); print("GNU readelf 2.47.0: sites=%d return_pc=%d call_pc=%d" % (len(re.findall(r"DW_TAG_(?:GNU_)?call_site(?=\))",s)),len(re.findall(r"DW_AT_call_return_pc:",s)),len(re.findall(r"DW_AT_call_pc:",s))))'
```

Both found 15,591 call-site DIEs, 15,591 `DW_AT_call_return_pc`, and zero `DW_AT_call_pc`; pyelftools counted 18 true tail markers. A return coordinate is not an instruction coordinate. The machine component's 15,376 site links are a distinct capture and population. The model has 8,905 recovered pair claims without per-claim instruction coordinates or transfer kinds. Thus none of these counts can be joined into a typed one-to-one association from the retained evidence. The two readers establish a reproducible count, not independent same-build call truth.

## 2. Source audit: surviving evidence and limits

The pinned bytes preserve the twin ELFs, manifests, function oracle, model, binding, qualification, score, build/source records, machine request/evidence/report, and component source blobs plus full producer tree history. The machine capture reports positive sites, unresolved sites, caller roots, extents, coordinates, fall-throughs and target identities. The inventory also preserves symbol and unwind/range metadata and the corresponding commitments. These sources may corroborate bytes, emitted starts, bounded decode observations, and scoped ownership hints.

The audited record set does not include authenticated same-link assembly listings, object files, linker maps, or a complete independent record of every final-link ordinary call site and its owner. It lacks the historical model exporter source commit/tree, and lacks machine producer JAR source-to-binary attestation. The historical score is pair-level, so its per-site coordinates, repeated reference-site groups, and transfer kinds are unavailable. Source/build identities and symbols, ranges, unwind information, relocations, and a shared decoder do not jointly establish exhaustive ownership or compiler all-calls completeness. A fresh build could change layout, bytes, optimization, ownership, or metadata and cannot repair the missing records for this measured link.

The machine source and runtime evidence describe the captured decoder invocation, but its `negativeCompleteness` and `complete` fields are false. The two historical recovery paths share bundled Ghidra/decoder components; their agreement cannot be treated as independent site evidence. Historical v2 reports 5,536 matched claims and 1,358 unknown edges within its own denominators, zero demonstrated fabrications, and no missed known positive. These are not cpe-v1 labels. They do not establish a sealed reference or complete recall. Inventory terms and redistribution status remain unresolved; public repository visibility is not permission. Absolute capture paths remain opaque metadata and must not be copied into a review artifact.

Evidence that could reopen the source decision would be newly located, authenticated same-link artifacts (for example, matching objects/listings/maps and a verifiable final-link relation) or a versioned independent examination of the original final bytes that establishes the missing ownership and completeness conditions. It must bind to this exact image and be independent of both tested recovery and the shared decoder. Reassessment must be versioned before any sampling. A rebuilt binary, matching endpoint, return PC, or a new decoder run does not satisfy this condition.

## 3. Admissible scoped observations and withheld labels

Any later observation is scoped to a cited caller range and exact image digest. Keep ordinary direct-call candidates, other transfers, and no-candidate observations as separate, co-occurring forms; a call candidate does not rule out a transfer at another site. A positive call observation requires a replayable whole instruction at the cited offset in stable bytes, an independently recomputed exact destination, concordant range hints, and an independent non-Ghidra instruction-boundary check. It must identify caller ownership and the exact emitted target. A matching endpoint is insufficient.

A no-candidate observation is scoped only to a matching domain digest whose ownership and ranges are supported and whose encoding search is exhaustive for the declared semantics. It says no admissible candidate was found in those ranges, not that the pair is globally absent. Unknown ownership, a possible unassigned fragment, incomplete bytes, unsupported encodings, uncertain relocation, conflicting evidence, or non-exhaustive search requires abstention for the affected question. Other transfers retain their own candidate and evidence; they are not ordinary direct-call pairs.

Preserve both original forms and cross-tabulate missing, abstaining, discordant and unsupported responses. Corroboration requires matching evidence that can be independently replayed. No tie-break promotes a label, and no reviewed label extrapolates to an unreviewed pair. Every historical cpe-v1 positive/negative label, score, verdict and additional-positive set W is withheld. A shared decoder output, two agreeing decoder outputs, disputed ownership, return coordinate, or matching pair endpoint cannot fill the missing evidence relation.

## 4. Proposed diagnostic frame and execution controls

This section transcribes the settled design in [#2123 comment 7891697223](https://github.com/minsago-elite/decomp_thing/issues/2123#issuecomment-7891697223) and the verified frame reported by [#2134 comment 7891336878](https://github.com/minsago-elite/decomp_thing/issues/2134#issuecomment-7891336878). It is not registration or execution.

The proposed frame has 8,936 distinct directed keys, ordered numerically by `(caller RVA, callee RVA)`. A key's priority is one 16-byte unsigned big-endian OS-random value. In a single first witnessed post-registration draw, assign one value per key in that fixed order; retain and commit the complete tape digest before selection. Ties stop the draw; reject collisions and preserve failed attempts. No redraw, replacement, reranking, outcome-dependent stopping, or sampling occurs here.

The exact allocations are:

| Group | Allocation | Meaning |
| --- | ---: | --- |
| Main allocations | 31 + 1,077 + 128 + 64 + 101 = 1,401 | Preserve the supplied aggregate allocation across the main groups. The four sampled caller-flag strata have sizes 4,548, 761, 227, 244; within each remaining main group sample `min(N,64)` |
| Main census component | 1,108 | All pairs outside known positives, including all 31 outside historical recovery; the supplied 31 and 1,077 census allocations remain distinct |
| Diagnostic | 77 | Thirteen occupied exclusion-reason-combination × caller-flag cells, separately sample `min(N,8)`; preserve empty cells and rootless exclusions |
| Pair forms | 2,956 | Two forms for each of 1,401 main and 77 diagnostic pairs, before controls |

Freeze frame, code, authorized custody, identities, caps, procedure, and qualification before registration. Keep failures and attempts; retain tape for replay under access controls. Record each `n/N`, `N/n`, repeated callers, and missingness. No live ranking, priority tape, pair scan, case inspection, selection, packet, or output consumption is part of this audit.

Six indicators across the four partially sampled main cells have proposed simultaneous exact limits: original agreement; substantive conflict; explicit abstention; corroborated call candidate; corroborated scoped no-candidate; corroborated other transfer. The family-wise tail threshold is `1/960` for each of 24 indicator × cell checks. Use exact hypergeometric tails and envelope every feasible completion of unavailable outcomes. Census groups retain completion uncertainty; diagnostic exclusions and operational missingness are descriptive. Do not report sampling inference or population estimates unless fixed, selection-independent responses are defensible.

**Hypothetical arithmetic control only.** The ruling records a J=24 control with 6,160 coverage checks and 21,210 missing-response envelopes. For a hypothetical cell with `N=4,548`, `n=64`, 58 observed events and four unavailable responses, the event-count envelope is 58 through 62 in the selected 64. The reported exact finite-population interval is 3,390 through 4,544. For exact reproduction, evaluate `P(X=x)=C(K,x)C(N-K,n-x)/C(N,n)` using integer binomial coefficients; for a tail, sum integer numerators and compare `960 × tail_numerator` with `C(N,n)`. Enumerate each feasible completion of the four unavailable responses and take the outer interval. These are stipulated arithmetic inputs and limits, not observations from this corpus. No such calculation here can be interpreted as a measured rate.

## 5. Review roles, custody, qualification and stop rules

Two different model families could qualify as model reviewers only after auditable blind isolation and approved handling. Disclose model identities, prior exposure, shared builder, and limitations; do not claim human or external independence. A reviewer session would receive one fresh single-packet request with no repository, tools, network, memory, labels, paths, crosswalk, or other opinions. Custody must retain request and response hashes, restricted logs, and access history. Structural leakage must be checked by permuting hidden labels. Six unseen balanced qualification controls and six masked sentinels per reviewer are instrument checks, not an estimated error rate.

Before access, demonstrate authorized custody and permitted handling, actual session isolation, blinding, capacity, complete frame and controls, qualification, resource caps, and stop/retry behavior. Stop before selection if any gate is missing, any restricted evidence might leak, the frame or source audit changes, blinding is lost, or a collision/control fails. Preserve failed attempts; no replacement or favorable redraw. The current workspace does not demonstrate reviewer isolation, and no permission to transmit restricted evidence is implied.

A separately documented, unblinded mechanical census could report only scoped observations if independently qualified. It cannot satisfy blinded-review, reviewer-agreement, or independent-adjudication criteria. It cannot promote labels or provide confirmatory cpe-v1 metrics. Decision ownership stays with the project maintainer under the governing issues; evidence custody, operational handling, and review classification are distinct roles. Prior access and exposure must be declared before any future assignment.

## 6. Controls and remaining work

Retain the [protocol controls](call-pair-controls-v1.md) as the arithmetic and evidence-control source. The proposed review must explicitly exercise these cases before use:

1. **Mismatched domain:** bytes or domain digest differ from the cited image/range; reject the observation for that scope and abstain.
2. **Embedded pattern:** candidate bytes occur inside a larger instruction; whole-instruction and independent boundary checks fail, so it is not a call candidate.
3. **Two transfers:** two separately supported transfers in the same domain co-occur; preserve both forms and do not force one exclusive class.
4. **Unavailable form:** one requested form cannot be produced or replayed; record it missing/abstaining and keep the other form distinct.
5. **Eligibility:** exact scoped caller and target are eligible only when emitted starts, ownership and image binding are independently supported; an endpoint resemblance or disputed owner does not qualify.
6. **Conflict:** positive and absence claims collide; preserve both, abstain on the affected question, and do not resolve by majority or decoder agreement.

The proposed diagnostic design must preserve explicit eligibility decisions, missingness, abstentions, weights and custody, and the stop rules above. No review result exists for these controls.

For #2123, criteria 1–3 have historical #2131 evidence, including its pinned replay and partitions. Criteria 4–6 depend on #2134's eight-view overlap and caller accounting; its comment records independent implementation comparison, but the issue remains open and the latest stated qualification/review work is outstanding. Criteria 7–14 remain open: this source audit informs source limits and controls, but no blinded two-reviewer classification, sample, weights from an actual draw, agreement, disagreement adjudication, independent same-build site evidence, counterexample review, or acceptance package has been performed. #2128's six inventory criteria have recorded verification evidence; inventory verification does not grant rights or label authority. #2131 closure evidence covers its stated replay criteria only and is not closure of #2123.

The review decision changes no protocol, historical scorer, capture, authenticated oracle boundary, production gate, or bundled isolated Ghidra worker design. Production analysis continues to use Ghidra through bundled Java APIs, without `GHIDRA_HOME` or external `analyzeHeadless`. No binaries, derived records, crosswalks, private paths, response material, or holdout information are published by this document.
