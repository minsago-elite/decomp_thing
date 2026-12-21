# Same-link source development replay

This offline utility inspects the original authored compiler-control attachments for [#2164](https://github.com/minsago-elite/decomp_thing/issues/2164). The versioned source contract specifies the persisted record shapes, evidence checks and fixture join. The measured run and its integrated corroboration have separate external identities. [Same-link source decision](../../../../docs/decisions/call-pair-same-link-source-v1.md)

The producer uses a bounded DWARF cursor and GNU objdump. Reconstruction walks the DWARF units and raw forms with pyelftools and decodes machine instructions with NASM's ndisasm. It enumerates candidate edges and dispositions independently. Both use the same ELF metadata vocabulary, canonical encoding, listing syntax and compiler lineage. They read the same retained compiler artifacts. The comparison accounts for reader and producer provenance and preserves both sets of raw commitments. The decoder subprocesses receive only temporary byte slices from the projected executable intervals.

## Offline operation

Use Python 3.12 with the dependencies in [requirements/oracle-generation.txt](../../../../requirements/oracle-generation.txt), GNU objdump, NASM ndisasm, Git and the GPG tools. The authored Python tests need only GNU objdump for instruction decoding. The frozen measurements and external expectations remain private. Put all files and caches under this checkout's ignored `build/` directory.

The input directory has `input/` containing the frozen attachments and `scope.json` containing the separate inspection scope. Copy only regular files from the authorized inputs. The implementation verifies the attachment count, paths, sizes and hashes, both attempt inventories, the common work inventory and the independent scope commitments. The historically recorded installation paths are inert. The existing offline toolchain verifier authenticates the retained signed packages.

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
  replay compare --out "$evidence/producer.$repetition" --other "$evidence/reconstruction.$repetition"
done
```

The sealing step pins the complete per-cell artifact and identity tables and comparison keys before inspection. Retain the printed digest separately. A revision change requires fresh maps, output directories and verification. The exact `verify` action reconstructs from the original inputs and checks every output byte, including both raw census commitments. An empty cross-reader comparison object means the normalized documents agree. The measured manifests, `provenance-gaps.json` and raw comparison documents retain abstentions and evidence from the measured run. A successful diagnostic process exit records completed inspection and replay.

The original authoring exercise reported two optimized local associations per compiler and two unproved calls in each unoptimized build. The four rebuilds and twelve twin checks are separate from the strict measured/capture-off comparison. Recorded strict equality failed in three settings. Missing individual tool inputs, authentication, custody and review remain visible. The pilot stop and the block on #2138 stand. [Pre-pilot decision](https://github.com/minsago-elite/decomp_thing/issues/2124#issuecomment-7895393230)

## Authored tests

```sh
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_same_link_source.py' -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_compiler_controls.py' -v
unshare -Urn -- python3.12 -B -m unittest discover -s tests/oracle -p 'test_call_pair_capture_comparison.py' -v
```

Run `decompengine.oracle.structural.SameLinkSource*Test` with the repository's JDK 21 test build. The hand-authored fixture creates the stripped selection through the existing selected-boundary, native population and structural call-population APIs. The projection exercises adjacent calls, unresolved coordinates, exclusions and changed inputs and access histories. Its oracle and native artifacts are synthetic and its report has untrusted diagnostic authority. The measured attachments supply no Kotlin fixture inputs. [Fixture join](../../../../src/test/kotlin/decompengine/oracle/structural/SameLinkSourceJoinTest.kt)
