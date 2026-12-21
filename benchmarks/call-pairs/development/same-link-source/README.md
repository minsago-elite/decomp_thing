# Same-link source development replay

This offline utility inspects the original authored compiler-control attachments for [#2164](https://github.com/minsago-elite/decomp_thing/issues/2164). The versioned source contract specifies the persisted record shapes, evidence checks and fixture join. The measured run and its integrated corroboration have separate external identities. [Same-link source decision](../../../../docs/decisions/call-pair-same-link-source-v1.md)

The measured producer uses a fixed-width ELF reader, a bounded DWARF cursor and GNU objdump. The measured reconstruction uses pyelftools on a bounded ELF stream, classifies its own typed observations and uses NASM `ndisasm` for its instruction boundaries and mnemonics. Each path schedules its decode windows, reconciles its object and linked transfers, accounts for linked and residual load ranges and evaluates coverage for its associations. A declaration requires a concrete definition in the registered companion CU. Overflowing relocation envelopes retain the raw records and unbounded table evidence.

Shared lineage includes the retained compiler run, offline history verification, ELF projection transport, pyelftools DWARF enum lookups, the decoder's immutable instruction representation, canonical census encoding and graph verification. An independent endpoint sweep checks that encoding preserves coverage and gaps on each container and for each reason. The comparison preserves both sets of role and census commitments and checks shared graph evidence and native results exactly. Decoder subprocesses receive temporary byte slices from projected executable intervals. The integrated implementation preserves the first candidate's bounded pyelftools adapter, mnemonic approach and authored controls and the second candidate's retained-evidence verifier and replay pipeline. [Bounded reader and authored controls](https://github.com/minsago-elite/decomp_thing/commit/4e6473498cc3dbf25dc6a961f3f61b267f247e35) · [Retained evidence and replay](https://github.com/minsago-elite/decomp_thing/commit/8648895af161d3ba8ffea6ad574ceff608e51b35)

## Offline operation

Measured replay uses Python 3.12 with the pinned generation dependencies, GNU objdump, NASM `ndisasm`, Git, `gpgv` and `bsdtar`. Authored Python verification uses the pinned packages and GNU objdump. Kotlin uses JDK 21 and the repository test build with digest-pinned test resources. Put all files and caches under this checkout's ignored `build/` directory. [Python dependency pins](../../../../requirements/oracle-generation.txt)

The input directory has `input/` containing the frozen attachments and `scope.json` containing the separate inspection scope. Copy only regular files from the authorized inputs. The implementation verifies the attachment count, paths, sizes and hashes, both attempt inventories, the common work inventory and the independent scope commitments. The historically recorded installation paths are inert. The existing offline toolchain verifier authenticates the retained signed packages. The graph separately binds the regular 5,098-byte `libc_nonshared.a` member of the locked `libc6-dev` package when its exact path and digest match. Its presence establishes file identity for the retained link-map input. [Supplemental identity ruling](https://github.com/minsago-elite/decomp_thing/issues/2159#issuecomment-7904298406)

Set `PYTHONPATH` to the pinned dependencies if they are installed in an ignored checkout directory. Run the following from the root on the committed reader revision. Set `evidence` to the private directory holding the input copy, maps and outputs. The example assumes the authorized input directory is `$evidence/frozen`.

```sh
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache" PYTHONDONTWRITEBYTECODE=1
mkdir -p "$TMPDIR" "$XDG_CACHE_HOME"
evidence=build/same-link-private
replay() {
  unshare -Urn -- python3.12 -B -m oracle.call_pairs.same_link_source "$@"
}

for mode in producer reconstruction; do
  replay seal --inputs "$evidence/frozen" --mode "$mode" --map "$evidence/$mode.map.json" \
    > "$evidence/$mode.seal.log"
done

for mode in producer reconstruction; do
  hash=$(tail -1 "$evidence/$mode.seal.log")
  for repetition in 1 2; do
    replay run --inputs "$evidence/frozen" --mode "$mode" --map "$evidence/$mode.map.json" \
      --map-sha256 "$hash" --out "$evidence/$mode.$repetition"
    replay verify --inputs "$evidence/frozen" --mode "$mode" --map "$evidence/$mode.map.json" \
      --map-sha256 "$hash" --out "$evidence/$mode.$repetition"
  done
done

for repetition in 1 2; do
  replay compare --inputs "$evidence/frozen" \
    --out "$evidence/producer.$repetition" --other "$evidence/reconstruction.$repetition" \
    --map "$evidence/producer.map.json" --map-sha256 "$(tail -1 "$evidence/producer.seal.log")" \
    --other-map "$evidence/reconstruction.map.json" \
    --other-map-sha256 "$(tail -1 "$evidence/reconstruction.seal.log")"
done
```

The sealing step pins the complete per-cell artifact and identity tables and comparison keys before inspection. Retain both printed digests before either mode runs. A revision change requires fresh maps, output directories and verification. The exact `verify` action reconstructs from the original inputs and checks every output byte. The `compare` action requires a verified producer run and a verified reconstruction under their designated maps before comparing native observations, graph dependencies and provenance-resolved records. Both original output inventories and the path-specific projected read histories remain available. An empty comparison report records agreement in the shared documents. The measured manifests, `provenance-gaps.json` and raw comparison documents retain abstentions and evidence from the measured run.

The original authoring exercise reported two optimized local associations per compiler and two unproved calls in each unoptimized build. The four rebuilds and twelve twin checks are separate from the strict measured/capture-off comparison. Recorded strict equality failed in three settings. Missing individual tool inputs, authentication, custody and review remain visible. The pilot stop and the block on #2138 stand. [Pre-pilot decision](https://github.com/minsago-elite/decomp_thing/issues/2124#issuecomment-7895393230)

## Authored tests

```sh
env -u PYTHONPATH python3 -B -m unittest tests.oracle.test_call_pair_same_link_source -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_same_link_source.py' -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_compiler_controls.py' -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_capture_comparison.py' -v
```

Run `decompengine.oracle.structural.SameLinkSource*Test` with the repository's JDK 21 test build. The source provider checks the requested case before opening resources and verifies the reconstruction catalog and case evidence against separate pinned digests. The recovery provider opens the separately pinned stripped material and freezes the native stream and model. The providers check the actual opens and seals against a predeclared chronology before giving the join both sides. The case expectations pin the exact inputs and replay output bytes. The join retains checked owner and target selection evidence under the original group ID. The history demonstrates the authored protocol in test scope. Witnessed custody remains unavailable and reports retain untrusted diagnostic authority. [Fixture join](../../../../src/test/kotlin/decompengine/oracle/structural/SameLinkSourceJoinTest.kt)

Both Python paths regenerate the authored resources and verify the function oracle's exact DIE and symbol evidence. Each portable fixture decoder checks a bounded opcode profile. GNU objdump independently checks the producer's authored decode windows. The reconstruction fixture substitutes its own bounded reader for NDISASM. Each decoder checks the authorized locations and exact bytes of the authored unclassified observations. The fixture profile applies only to the authored resource tests.

```sh
python3 -B -m tests.oracle.same_link_source.fixture_source build/same-link-authored
```

Compare the regenerated `source/` and `recovery/` directories to their tracked counterparts. Each source case records the producer's source artifacts and retains the reconstruction's separate commitments. The role catalogs bind the active fixture helpers and pinned Python reader dependencies. The authored role audit follows local imports inside nested functions in both producer modes and profiles both reader modes. `history.py` and `supplement.py` are measured producer-path helpers; the fixture path does not call them. Supplemental package modules are bound only where the measured history path uses them and are not fixture dependencies. Native fixture material is text-encoded and content-addressed. The recovery resource contains stripped bytes and authored native site inputs.

| Original controls | Authored checks |
| --- | --- |
| Adjacent calls, swapped origins, repeated return candidates and mixed-kind ambiguity | `SameLinkSourceAuthoredTest` checks the native locators, edges and exact membership. Kotlin checks the resulting denominators and ledger outcomes. |
| Both conflict directions, including failed traversal and conflicts between singleton obligations | Python checks retained proposals, errors and stop conditions. Kotlin checks the native fixture stop before deriving a ledger. |
| Empty or missing records, unresolved `addrx`, lexical owner, tail flag and missing origin | Python checks retained raw fields and stopped or unresolved obligations. Kotlin checks the applicable authored projections and preserves null targets. |
| Overlapping, shifted, packed and malformed relocations, changed opcode or target, load ambiguity, prefix failure | Python exercises the projected ELF, distinct decoders and original listings. Both paths must retain the same coverage and raw records. |
| Equal coordinate values of different kinds | The possible transfer at `0x105` retains its attested two-byte extent and null return. Both complete variants reach the Kotlin ledger with separate native coordinate spaces. The failed prefix and missing document stop before the ledger. |
| Selected exclusions, ownerless recovery, changed bytes, swapped witnesses, missing seals and access order | Kotlin checks the authored seals and replays the original boundary and ledger APIs. |
