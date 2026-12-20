# Registered Debian call-pair enumeration

This directory contains the input and quarantine profiles for [#2143](https://github.com/minsago-elite/decomp_thing/issues/2143). The [registration](../../../../docs/decisions/call-pair-corpus-v1.md) is pinned at commit `22733cafcf563bec93ad347a1f2793a07da3c49a`. The output is an ordered, unranked enumeration for the first criterion of [#2137](https://github.com/minsago-elite/decomp_thing/issues/2137). Its installed paths and source languages are provisional. Target inspection, graph dispositions and the phase commitment belong to #2137.

## Reproduce

Run from the repository root on Linux x86-64. Use Python 3.11 or newer with its standard `gzip` and `lzma` modules, GnuPG `gpg` and `gpgv`, and curl with HTTPS support. The commands also use Git, `cmp`, `wc` and `sha256sum`. The offline commands use util-linux `unshare` on a system with unprivileged user and network namespaces. A disconnected Linux environment can run the same Python commands directly if namespaces are unavailable.

Choose a new ignored run directory under `build/`.

```sh
mkdir -p build/tmp build/cache build/screen-run
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export GH_PAGER=cat PAGER=cat PYTHONDONTWRITEBYTECODE=1
r=build/screen-run
python3 -B -m oracle.call_pairs.screen acquire \
  --inputs "$r/inputs" --scratch "$r/verify-a" >"$r/acquire.log" 2>&1

unshare -Urn python3 -B -m oracle.call_pairs.screen replay \
  --inputs "$r/inputs" --scratch "$r/verify-a" --output "$r/a.jsonl" >"$r/replay-a.log" 2>&1
unshare -Urn python3 -B -m oracle.call_pairs.screen replay \
  --inputs "$r/inputs" --scratch "$r/verify-b" --output "$r/b.jsonl" >"$r/replay-b.log" 2>&1
cmp "$r/a.jsonl" "$r/b.jsonl"
wc -lc "$r/a.jsonl" "$r/b.jsonl"
sha256sum "$r/a.jsonl" "$r/b.jsonl"

unshare -Urn python3 -B -m oracle.call_pairs.screen audit \
  --inputs "$r/inputs" --scratch "$r/verify-audit" --ledger "$r/a.jsonl" >"$r/audit.log" 2>&1
unshare -Urn python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_screen.py' -v
python3 -B scripts/check-generic-leakage.py --json
git diff --check 22733cafcf563bec93ad347a1f2793a07da3c49a
git diff --check
```

Acquisition requests the three archive keys and five release/index files in [the import profile](trixie-13.8.json). It first verifies the exact InRelease bytes and all three primary/signing fingerprint pairs using an isolated GnuPG home and keyring constructed from the pinned armored-key bytes. Debian publishes the [primary fingerprint list](https://ftp-master.debian.org/keys.html) and the [trixie announcement](https://lists.debian.org/debian-devel-announce/2025/04/msg00001.html) also publishes the archive signing subkey fingerprint and download digest. The profile preserves the key URLs by filename, sizes, exact digests and both fingerprint types. The index digest and byte count must agree with both the authenticated `SHA256` table and the registration. Acquisition logs the requested and effective URLs. Its bounded fallbacks address the same immutable Snapshot files or the archive's SHA-256 by-hash paths. Retain the exact armored keys, InRelease and indexes in the input directory for future offline runs.

Replay authenticates every retained input before enumeration and consumes the checked index streams. The temporary keyring and ledger are stored inside the checkout. A missing input, mismatching signed field, invalid signature or changed index fails the command. The completed ledger is placed at a new read-only path after successful enumeration. The audit has its own metadata parser, joins, size predicate, path counting and entry ID framing. It independently derives the candidate set and compares both membership and the provisional language per ID, then checks the declared count. Its membership hash covers each raw entry ID followed by a tab, an ASCII language label and LF, in encoded ID byte order.

## Read the ledger

Each LF-terminated line contains a UTF-8 JSON object with sorted keys. The first record contains the import, policy, signature identities and [quarantine rules](quarantine-v1.json). The last record contains reconciled totals. Source and binary groups appear by name in byte order, with version or architecture and row ID breaking ties within their respective groups. Source entries carry the registered length-framed ID in lowercase hex when there is exactly one descriptor. Row IDs identify canonical source or binary metadata records. Duplicate metadata and provider rows retain occurrence counts.

- A source record refers to its name's Contents-source record, which preserves distinct qualifying path bytes, language counts and raw ownership counts. The versionless Contents-source names give unresolved attribution when a name has multiple source records. Root `debian/` paths contribute to the packaging count. Count only `.c`, `.C`, `.cc`, `.cpp` and `.cxx` by exact case. Equal positive counts go to C++.
- Each binary row preserves the exact package and source declarations, archive identity, version join, possible source row IDs, architecture and Contents association. A missing explicit Source version uses the exact binary version. A `+bN` suffix is evidence of a binary-only rebuild when the explicit source version matches the version preceding that suffix. Contents-amd64 providers are joined by package name and require a unique amd64 binary to attest a path claim. Unresolved binary claims remain visible and contribute no program mapping. A separately resolved binary can still attest a path for the same exact source.
- Component byte totals count each distinct compressed SHA-256 and size once, including native archives and compressed diffs. Filenames and occurrence counts are retained. Detached signatures and the descriptor are recorded alongside the components. Conflicting component metadata or unknown component types give explicit exclusion reasons. The limit includes exactly 8 MiB.
- The source flag `screen_candidate` identifies the complete unranked set. The source record includes all applicable exclusions, so individual reason counts can overlap. The `source_outcomes` counts use complete reason combinations and partition the population. Installed provider claims identify file paths only. Source name matches flag leads under the frozen quarantine rules, and exposure stays unresolved for other names. Component dispositions are null.
- Contents rows with unresolved syntax are tallied by raw-row digest. The pinned indexes preserve the complete raw input population, including rows outside `/usr/bin/` and files outside the implementation suffixes.

Keep the input bytes, keys, logs and generated ledgers under ignored `build/`. The repository profiles contain their identities and regeneration instructions.

## Registered-input verification

The two network-isolated runs produced 212,898 identical JSONL records and
216,886,190 bytes per ledger. Ledger SHA-256 is
`869943e2fa854c1d9590a39fa451695852e9380fcec0bc3f0cb38863242bc1da`.
The independent audit matched all 5,980 IDs and provisional languages.
Candidate membership SHA-256 is
`d00be1de0bb2e6a84ba6fbf91c7dd38dc624e09321819138a8f111d7c198e8b4`.

| Population | Count |
| --- | ---: |
| Sources paragraphs and distinct rows | 37,652 |
| Distinct source names | 37,591 |
| C candidates | 4,009 |
| C++ candidates | 1,971 |
| Excluded source rows | 31,672 |
| Packages paragraphs and distinct rows | 68,829 |
| Distinct binary names | 68,824 |
| Architecture amd64 binary rows with resolved source joins | 35,135 |
| Architecture all binary rows | 33,694 |
| Binary rows with explicit binary-only rebuild versions | 13,064 |
| Unique amd64 binary rows with installed program claims | 9,546 |
| Contents-source physical rows | 14,366,152 |
| Contents-source attributed owner links | 17,255,101 |
| Contents-amd64 physical rows | 1,853,345 |
| Contents-amd64 rows for the installed program path prefix | 33,203 |
| Contents-amd64 provider links for those paths | 33,681 |

Forty-five source rows recorded ambiguous source Contents attribution
alongside any other applicable exclusion reasons. The signed Contents-source
index contained one physical line without an owner delimiter, adjacent to
a row in a test-data directory. The ledger retains the unparsed line's digest
and count. The signed input retains its original bytes.

The run used Linux x86-64, Python 3.14.11, GnuPG 2.5.25, curl 8.24.0,
util-linux 2.42.4 and Git 2.56.1. The recorded acquisition took 4.806 seconds.
Replay took 24.626 and 23.810 seconds with peak Python RSS of 664,472 and
664,592 KiB, respectively. The independent audit took 10.538 seconds and
156,428 KiB. All nine authored offline controls passed with zero skips.
The neutrality scanner reported zero findings and both whitespace checks passed.
