# Same-link source development replay

This offline utility inspects the original authored compiler-control attachments for [#2164](https://github.com/minsago-elite/decomp_thing/issues/2164). The versioned source contract specifies the persisted record shapes, evidence checks and fixture join. The measured run and its integrated corroboration have separate external identities. [Same-link source decision](../../../../docs/decisions/call-pair-same-link-source-v1.md)

The producer uses a fixed-width ELF reader, a bounded DWARF cursor, and GNU objdump. Reconstruction uses pyelftools on a bounded ELF stream and a separate DWARF walk and value resolver. NASM's `ndisasm` supplies reconstruction instruction boundaries and mnemonics. The two paths parse listings, resolve placements and owners, check relocations and operands, partition image geometry, and enumerate candidate edges through separate implementations.

Shared lineage includes the retained compiler run, the offline history verifier, the projected byte store, decoder subprocess framing, scan scheduling and event reconciliation, coverage and gap collection, raw census assembly, and canonical JSON. The comparison preserves both sets of role and census commitments, then checks shared graph evidence and native results exactly. Decoder subprocesses receive only temporary byte slices from the projected executable intervals. The bounded pyelftools adapter, mnemonic approach and authored controls were adapted from Claude Sonnet 5.5's candidate A. The retained-evidence verifier and replay pipeline build on GPT-6.2 Sol's candidate B. [Candidate A](https://github.com/minsago-elite/decomp_thing/commit/4e6473498cc3dbf25dc6a961f3f61b267f247e35) · [Candidate B](https://github.com/minsago-elite/decomp_thing/commit/8648895af161d3ba8ffea6ad574ceff608e51b35)

## Offline operation

Use Python 3.12 with the pinned generation dependencies, GNU objdump, NASM `ndisasm`, Git, `gpgv` and `bsdtar`. The authored Python and Kotlin tests both require `python3.12`, `objdump` and `ndisasm` on `PATH`. A runner without `ndisasm` needs Ubuntu's `nasm` package. Kotlin uses JDK 21 and the repository test build. Put all files and caches under this checkout's ignored `build/` directory. [Python dependency pins](../../../../requirements/oracle-generation.txt)

The input directory has `input/` containing the frozen attachments and `scope.json` containing the separate inspection scope. Copy only regular files from the authorized inputs. The implementation verifies the attachment count, paths, sizes and hashes, both attempt inventories, the common work inventory and the independent scope commitments. The historically recorded installation paths are inert. The existing offline toolchain verifier authenticates the retained signed packages. The graph separately binds the regular 5,098-byte `libc_nonshared.a` member of the locked `libc6-dev` package when its exact path and digest match. Its presence establishes file identity for the retained link-map input. [Supplemental identity ruling](https://github.com/minsago-elite/decomp_thing/issues/2164#issuecomment-7904298406)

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
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_same_link_source.py' -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_compiler_controls.py' -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_capture_comparison.py' -v
```

Run `decompengine.oracle.structural.SameLinkSource*Test` with the repository's JDK 21 test build. The test process generates the authored files through both Python readers and checks the source, recovery and four output commitments against the predeclared case documents. The fixture uses only the stripped twin for the native freeze and replays the selected boundary and ledger through the existing Kotlin APIs. The trust and chronology controls use authored events. Reports retain untrusted diagnostic authority. [Fixture join](../../../../src/test/kotlin/decompengine/oracle/structural/SameLinkSourceJoinTest.kt)

| Original controls | Authored checks |
| --- | --- |
| Adjacent calls, swapped origins, repeated return candidates and mixed-kind ambiguity | `SameLinkSourceAuthoredTest` checks the native locators, edges and exact membership. Kotlin checks the resulting denominators and ledger outcomes. |
| Both conflict directions, including failed traversal and conflicts between singleton obligations | Python checks retained proposals, errors and stop conditions. Kotlin checks the native fixture stop before deriving a ledger. |
| Empty or missing records, unresolved `addrx`, lexical owner, tail flag and missing origin | Python checks retained raw fields and stopped or unresolved obligations. Kotlin checks the applicable authored projections and preserves null targets. |
| Overlapping, shifted, packed and malformed relocations, changed opcode or target, load ambiguity, prefix failure | Python exercises the projected ELF, distinct decoders and original listings. Both paths must retain the same coverage and raw records. |
| Equal coordinate values of different kinds | Python checks the exact possible-transfer algebra and drives native predecessor coverage with a decoded trap. The Kotlin ELF control uses a decoded indirect call with an unresolved destination at the return address. |
| Selected exclusions, ownerless recovery, changed bytes, swapped witnesses, missing seals and access order | Kotlin checks the authored seals and replays the original boundary and ledger APIs. |
