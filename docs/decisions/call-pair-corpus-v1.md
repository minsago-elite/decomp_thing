# Call-pair corpus registration v1

**Decision for [#2135](https://github.com/minsago-elite/decomp_thing/issues/2135), under [#2124](https://github.com/minsago-elite/decomp_thing/issues/2124) and [milestone 41](https://github.com/minsago-elite/decomp_thing/milestone/41).** This records the settled design for a future registration. It is not a sampling commitment, corpus draw, release approval or empirical result. The measurement contract remains [cpe-v1](call-pair-evaluation-v1.md). Production gates and the authenticated oracle boundary remain as specified there.

## Population and source pin

Use only the signed Debian trixie main amd64 import at [13.8, 20261121T093758Z](https://snapshot.debian.org/archive/debian/20261121T093758Z/dists/trixie/InRelease). Its InRelease is 140,420 bytes with SHA-256 `bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870`. Verify the signature and the four declared inputs before any future screen:

| Index | Bytes | SHA-256 |
| --- | ---: | --- |
| `main/Contents-amd64.gz` | 12,699,567 | `3fb7f46705dee87d0721df64b7bc461a862edb4933c358973d55954e1fb0db48` |
| `main/Contents-source.gz` | 95,541,742 | `73e53c6cbf5fda03667dc6b42687c4be25d6ada24e7db2af4d43da7359bf3900` |
| `main/binary-amd64/Packages.xz` | 9,679,304 | `be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412` |
| `main/source/Sources.xz` | 10,538,456 | `b449439c113900c8607c1005f7a1ec0704d0f3b7376ba312b2150c79e4e4e06c` |

The 13.1 import was considered during proposal comparison and is not selected. Bind each screened source name, exact Debian version and lowercase descriptor SHA-256 text to the patched source. The descriptor is excluded from the compressed source size sum. Sum distinct compressed source components and admit no entry over 8 MiB. Cross-check descriptor contents within the bounded screen. Include native single archives. Require an amd64 binary mapping and an installed program candidate in the index. Record ambiguous version joins and reject unresolved joins.

The initial screen is at most 96 entries per provisional language, performed once with no expansion after yield is observed. Count distinct source-relative implementation paths case-sensitively: `.c` for C, and `.C`, `.cc`, `.cpp`, `.cxx` for C++. Exclude `debian/` paths and entries with no qualifying implementation path. Compare representative and target tuples field by field as unsigned UTF-8 bytes, with no locale collation. Resolve source and binary records from the pinned indexes.

Inspect screened source and packaging. Binary archive inspection is limited to member metadata plus ELF and program headers. Select a regular ELF64 x86-64 `ET_EXEC` or `ET_DYN` with `PT_INTERP` for PIE, executable load bytes and an unambiguous first-party native target. Exclude wrappers, examples, test-only, generated-only and ambiguous targets. Within the fixed target, choose the first qualifying installed path, binary package and build target in byte order. The authoritative language is the majority of distinct handwritten first-party translation units in that target, with ties to C++. Keep mixed composition. A later compile-trace mismatch invalidates the row without changing its draw. Build success and debug coverage do not affect eligibility.

Before admission, retain a documented source redistribution basis, file-level terms, notices, modifications and unresolved rights cases. Archive membership alone does not establish rights. Keep rights for derived files separate. Until redistribution is authorized, publish metadata and regeneration directions only.

## Families, quarantine and representatives

Seal the provenance graph across both language screens and development material before family ranking. Review every normalized implementation-content match and evidence of common source history, aliases, forks, vendor metadata and generated provenance. Compare both original hashes and hashes after CRLF-to-LF normalization. Merge transitively when entries share first-party target implementation or shared generated target implementation. Record common third-party support as a correlation, not a merge criterion by itself. Exclude components whose lineage is uncertain. Retain evidence and reasons for each edge and rejection.

Quarantine prior study exposure, the development GCC family, authored and archival fixtures, and components touching the predeclared toolchain/development quarantine, including GCC, LLVM, binutils, GDB and glibc. Fix one lexical representative and target for each component before a family draw. Keep every variant of an upstream family on one side. Order tuples by unsigned UTF-8 bytes, field by field.

The four-entry ruling example shows why family resolution precedes ranking. For entries A1, A2, B1 and C1, ranking entries and then collapsing duplicates gives family A a place among the first two families in 20 of 24 orders. B and C each appear in 14 of 24. Ranking the three resolved families gives each a place in 4 of 6 orders. The family inference frame is the sealed screened frame after pilot removal.

## Commitments and deterministic ordering

Screen, pilot and holdout use separate commitments and future public randomness. No live draw is made by this decision. For each phase, canonically encode a manifest containing version, registration commit, phase, prior commitments and the complete immutable ledger file paths, byte counts and hashes. Paths are unique and bytewise ordered. Encode UTF-8 with ASCII keys sorted, no insignificant whitespace, no floats or duplicate keys, and a final LF. SHA-256 of those exact bytes is the phase input digest. Publish the manifest or retain a verifiable restricted copy where publication would expose protected material. An independent audit reproduces exact bytes.

Use the first public commitment comment for a phase as its timestamped event. It must state the exact manifest digest and registration commit. Preserve the comment ID, original bytes, server metadata and independently witnessed receipt. Pin quicknet and the verifier before the first commitment. Given Unix timestamp `t`, use round `1 + ceil((t + 86400 - 1692803367) / 3)`. The seven-day verification deadline starts at scheduled round time. A malformed, edited, deleted or conflicting commitment, missed advance record, or unverifiable response stops that phase. There is no fallback round, reseed or redraw. Record abandoned registrations.

Let `P(x,...)` concatenate each field's unsigned 8-byte big-endian byte length and raw bytes. Text is exact UTF-8. Let `H(...)` be SHA-256 of `P`, returning 32 bytes. Entry ID is `P(name, version, descriptor-hex)`. Family ID is `H("family-v1", *sorted distinct entry IDs)` with IDs sorted by unsigned encoded-byte order. For phase string exactly `screen`, `pilot` or `holdout`, seed is `H("call-pair-corpus-v1", phase, phase-input-digest, verified 32-byte beacon randomness)`. Rank an eligible ID by `H("rank-v1", seed, language, ID)`, lowest first and ID as tie-break. Language is exactly `C` or `C++`. Screen ranks entry IDs. Pilot and holdout rank family IDs with separate commitments. Validate the registered sampling assumptions before reporting uncertainty.

Toy ordering check only. Use a 32-byte zero input digest, 32 mock randomness bytes each equal to 1, C language, version `1.0`, and a descriptor field of 64 ASCII zeroes. Families are A={a1,a2}, B={b1}, C={c1}. The seed is `70865e8f8a13981cd9f25896e3f0ae3e99eccb2441d69523d71c39b4f3b32394`; rank prefixes A, B and C are `88ecbd78`, `69043635` and `d5550958`. Order is B, A, C. These toy values commit no real phase.

## Pilot, holdout and outcome retention

Require at least 18 eligible families in each final language. Draw two pilot families per language. Use development material and pilots only to calibrate harness, instrumentation, resource ceilings and adapters. Before the holdout draw, seal the remaining ledger, tool versions and semantics, resource limits, custody, review sampling and comparisons. Draw 16 holdouts per final language. No build-conditioned eligibility. Underfill, failed evidence controls, unresolved custody or infeasible resources stop the process before holdout. Amendments require a new version. After draw, retain every scheduled outcome, including compromised rows. Low yield is itself retained. Never replace a failed, unavailable or compromised row.

Use GCC 14 and Clang 19 with GNU assembler and BFD selected from source compilation. All rows use `-g -gdwarf-5 -fno-lto`. Per family, the two `-O2` rows are confirmatory and the two `-O0` rows are diagnostics. This yields 144 planned cells, including 64 confirmatory holdout cells. Pin exact revisions, packaged inputs and effective flags. Each cell has one measured attempt and a separate fresh rebuild. Permit one documented infrastructure retry only before any compilation output. Preserve both captures and any divergence. Never substitute the rebuild for the measured attempt.

The authored two-file debug control found two ordinary direct calls at all four compiler/setting combinations. At GCC 16.2.1 20260926 and Clang 23.1.7, each had two linked calls. At `-O0`, each had zero call-site records and no all-calls attribute; at `-O2`, each had two records and the attribute. Thus zero records alone cannot establish absence, and a zero known-positive denominator does not demonstrate recall. This is a feasibility control only, not prevalence or accuracy evidence.

The paired-coordinate control showed that Clang's default assembler placed the second target at `0x1178`, while external GNU assembler placed it at `0x1180`; the `.text` hashes differed (`f221fe9a74cee853b87f20c416a57243480fd1b6280de25c62b131ad2baa3bdf` and `2089ad0c2a376a626b283734800daa2fb032c72e198a1544251c4b10e36b6f12`). Both recorded builds returned zero, and four optimized call-site records were return-only. The observed eight-byte placement change means a listing from another build cannot complete evidence. Rerun both authored controls under the exact frozen profile. Bind listings, objects, relocations where present, final placement and bytes from the same link. Require authenticated, unique, bidirectional instruction-to-return evidence for the two optimized ordinary calls under each compiler. No edited or sibling assembly and no fixed subtraction. Establish the reviewed source contract under #1726 first. Missing evidence requires abstention; it does not imply a negative.

Keep rich links, verified stripped derivatives and complete build records behind the oracle boundary. Isolated workers see only stripped inputs and frozen settings. Verify twin loaded semantics. Independently audit seals, source identity, family separation, rights, outcome ledger, failure retention and non-replacement before any held-out access. Preserve isolated worker execution and bundled Ghidra Java API integration; production analysis must not need `GHIDRA_HOME` or an external `analyzeHeadless` installation.

## Feasibility quantity and uncertainty

The bounded primary feasibility quantity is the fraction of the 32 scheduled holdout families lacking a usable comparison on at least one optimized row. A family comparison is usable only when both prespecified tools have complete valid captures, common semantics, verified inventory and common reference, positive prediction denominators, and at least one established positive. An indeterminate interval is usable. Failed, compromised, incomplete or undefined comparisons remain in the denominator and retain null recovery metrics.

Accept a conservative 95% allowance of 0.2401 (24.01 percentage points) for this one bounded quantity only, under fixed responses, independent uniform sampling without replacement within each language, 16 families per language and equal language weights. The per-stratum moment bound is `sqrt(ln(40)/(2*16))`; averaging two independent strata gives `sqrt(ln(40)/64) = 0.2400806978`, rounded upward to 0.2401. If assumptions fail, withhold this calibration and report the panel exactly. This is not a general software-population claim. Keep the joint 90% decision, missing-data sensitivity, cpe-v1 identification intervals, review uncertainty and panel description separate.

For example, if 8 of the 32 scheduled families lack a usable comparison, the observed panel fraction is 8/32 = 0.25. The allowance gives a clipped interval `[max(0, 0.25-0.2401), min(1, 0.25+0.2401)] = [0.0099, 0.4901]`, conditional on the registered assumptions. This is an arithmetic illustration, not an observed outcome. It does not turn null metrics into successes.

## Required audit record

Retain immutable, byte-counted and hashed records with phase-specific freeze points.

| Record | Minimum fields | Freeze and independent check |
| --- | --- | --- |
| Input | source name/version/descriptor; pinned index identity; package mapping; implementation paths and counts; compressed component names and lengths; target tuple; ELF class, machine, type and interpreter; exclusions | Screen manifest before screen commitment; verify source pin and bounded inspection |
| Graph | entry and family IDs; candidate edge endpoints; edge type; original and normalized hashes; path/history/vendor/generator evidence; decision and reviewer; quarantine and representative | Seal complete graph before pilot ranking; independently reproduce IDs and review edges |
| Rights | source and file terms; notices; modifications; redistribution basis; unresolved items; derived-file disposition | Before admission; independently verify basis, keep derived rights separate |
| Assignment | phase; manifest digest and registration commit; prior commitments; comment ID and original bytes; UTC server metadata; beacon round and response; verifier version; ranks; language; family and representative | Freeze each phase before its commitment; independently verify receipt, bytes and ranking |
| Attempt | family, target, compiler/linker/assembler versions; exact and effective flags; environment; inputs; measured/rebuild identity; commands; resource limits; start/end; retry reason; output hashes and lengths | Seal settings before holdout draw; preserve every attempt and divergence; verify same-link evidence |
| Outcome | scheduled cell; status; failure/compromise/unavailability reason; twin and inventory status; reference and prediction availability; denominator status; null or interval metrics; comparison usability | Record after attempt without replacement; independently audit completeness and denominator treatment |
| Access | custodian and worker identities; material and hash; access time; authorization; attestations; prior exposure; deviations; holdout-access event | Freeze custody plan before holdout; independently verify seals and exposure chronology |

This document predeclares design only. It authorizes no package-index enumeration, source download, real selection, live beacon draw, build, capture, recovery, study label or held-out access. No result or permission claim is implied.
