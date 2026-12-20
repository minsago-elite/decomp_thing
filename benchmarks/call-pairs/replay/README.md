# GCC driver development replay inventory

[Inventory v1](inventory.json) pins 55 paths and 51,184,548 stored bytes at study
snapshot `b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d`. All paths are relative to
the repository root. The SHA-256 and byte count on each row describe the stored
file. Gzip rows also commit to the decoded bytes. This inventory references the
existing evidence for #2128. It confers no distribution, scoring, or release
authority.

## Capture identities

- **GCC inputs.** The upstream release is GCC 16.2.0, Git
  `78d4ac73dd391005b895a6148cd9831e28e1208b`, signed tag object
  `1831ac03fd08e3400c16b29f21762e6b326a618d`. The source lock pins the signed
  107,200,820-byte tarball and its notices. The build record binds the driver
  twins to the `linux/amd64` image
  `sha256:510c510f300d811df22c7769633575a94939073b529a73125bf96cfb96dc7248`,
  GCC 16.2.0, and GNU Binutils 2.44 for `ld` and `strip`. The reproduction
  record supplies a separate image identity. The normative build inputs,
  environment, commands and output commitments stay in those records.
  [GCC source lock and build notes](../../../oracle/gcc/16.2.0/README.md)
- **Historical score capture.** The model used by the stored call, function,
  and surviving-symbol scores is `stripped-recovered-program-model.json`,
  7,634,939 bytes and SHA-256
  `0c6814473ef9e05d5b9f77c3fea837bc16e0812c4bb0c2e273bd5d695736f379`.
  Its binding records a 136,177-byte full-mode exporter with SHA-256
  `854b7635c28dcb226e0fbe24b879c2f377c6b682496131254a985270dfc4fd29`,
  separate profile hashes, and receipt-lineage hash
  `d74f6e5c58a94c3f36ad3c29f03cd00d41493412086cee3b40db4d1c03dc58c5`.
  The binding and qualification are the available capture identification
  here. The inventory has no independently authenticated exporter source
  commit/tree or host resource envelope for this model. The qualification
  records an incomplete driver capture.
  [Historical scores and their scope](../../../docs/gcc-oracle-accuracy-coverage.md)
- **Selected function replay.** Its distinct model is
  `production-function-replay/model.json.gz`, 8,819,191 bytes decoded with
  SHA-256 `0c8f89f9346782f4bcc9ee4d421200aa7ba29122ce762eb4b267b64b0496d1c1`.
  Its 153,413-byte full-mode exporter generation 17 records SHA-256
  `0ee91d684d310357363cbf8516b2dc65b5f56c4b38c62d4c9e09304eb3ecafaf`.
  Actions run 40212192598 used checkout commit
  `f4904e7d21063636ee8a77b298eac08eb1894283` and PR head
  `202de6b234500419c37c412f385a0da948b98a78`, both with tree
  `7fc1055b170b357c0759e3307375765da24b6109`. The export and replay execution
  receipts record derivations of 373.428 s and 6.293 s and sampled peak
  resident bytes of 768,897,024 and 1,046,933,504. The operation's recorded
  deadline is 1,800,000 ms. These observations belong to that hosted capture.
  Its selected measurements cover function starts and surviving identities.
  [Selected replay and source evidence](../../../oracle/gcc/16.2.0/production-function-replay/README.md)
- **Machine-call component.** Its source is
  `98597c5f1c2c5865d75a1338761af1715bc8ce77`, tree
  `7dc2316e9f0d8d4a014feed10e4a0892c3ec7af5`. It uses the rich ELF,
  canonical oracle and manifest from that commit, and its own bundled decoder,
  bridge hash, bundle manifest hash and producer JAR commitment. Its request
  bounds execution to 1,800,000 ms, output to 67,108,864 bytes, and traversal
  to 10,000,000 instruction attempts, with additional root, call and work limits.
  Exact producer JVM version and peak memory are unverified here. The JAR
  commitment records a build observation. The report has positive witnesses
  and unresolved sites and leaves negative completeness false.
  [Machine request and runtime evidence](../../../oracle/gcc/16.2.0/machine-call-component-v1/)
- **Optional external-call component.** Its independent composition producer is
  `47de7b184b61306d1e45276888619d34247101b7`, tree
  `2ad2f0da5a6941418ed44fe0a4c8abceca5dde8e`. It has its own bridge, bundle
  manifest and producer JAR commitments, with the original machine component
  as an input. Its request bounds execution to 1,800,000 ms, output to
  67,108,864 bytes, and calls to 100,000. Exact producer JVM version and peak
  memory are unverified here. Dynamic provider and interposition outcomes
  remain unresolved. Static import requests are separate from internal pairs.
  [External request and runtime evidence](../../../oracle/gcc/16.2.0/external-call-component-v1/)

The bundled Ghidra archive is version 12.1.3, 569,445,154 bytes, SHA-256
`93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54`. The
component envelopes record language `x86:LE:64:default` version `4.8` and
capture-specific bridge and bundle hashes. CPython and Git suffice for the
offline checks.

## Local history and offline verification

Use an ordinary Git checkout without partial-clone filters. Acquire each needed
commit while online, before verification. A full local checkout may already
contain these objects. Fetch only the applicable lines below from a checkout
whose contents you are authorized to access. These commands leave the checked
out branch and retained files alone.

```sh
# Required by the retained machine verifier.
git fetch --no-tags --no-recurse-submodules --depth=1 https://github.com/minsago-elite/decomp_thing.git 98597c5f1c2c5865d75a1338761af1715bc8ce77
# For comparison against the original study tree.
git fetch --no-tags --no-recurse-submodules --depth=1 https://github.com/minsago-elite/decomp_thing.git b9a64e8336236a4456f777a8b3e0f7ca9e4ef22d
# For the optional external verifier, in addition to the machine commit.
git fetch --no-tags --no-recurse-submodules --depth=1 https://github.com/minsago-elite/decomp_thing.git 47de7b184b61306d1e45276888619d34247101b7
```

The machine check uses the producer commit and full hierarchy of 239 distinct
tree objects including the root. The eight `source.files` and `inputs`
references in its [evidence manifest](../../../oracle/gcc/16.2.0/machine-call-component-v1/evidence.json)
specify the five producer source blobs and the three input blobs. The tested
sufficient object set also includes `.gitmodules`, for nine blobs and
33,661,670 uncompressed object bytes in total. Keep the full hierarchy if using
an existing local object pack. Retaining only trees on the file paths failed.
The sufficiency control used a checkout without submodule contents.
[Object-availability control](https://github.com/minsago-elite/decomp_thing/issues/2128#issuecomment-7887468071)

The external check uses the full tree hierarchy of its producer commit, the
eleven `source.files` blobs, the rich ELF, `.gitmodules`, and the machine
`sourceEvidence` blob with its sibling request and stored report in that
commit. Following that manifest requires the original machine producer and
its objects above.
[External source and input paths](../../../oracle/gcc/16.2.0/external-call-component-v1/evidence.json)

The study comparison uses the study commit and tree
`658f7153e6010890f9c390fa354a04459051c116` with the paths and blobs in the
inventory. The selected function verifier instead reconstructs its source
identity from its retained `source-tree.nul`, `source-head.commit` and
`source-checkout.commit`, and needs the canonical oracle and its 23 retained
payloads from disk. The historical scoring tools use the retained twin inputs,
oracle, bound model, binding and qualification from disk. They use
`pyelftools==0.33` for the DWARF call-site path and the generation dependency
lock also pins `fastjsonschema==2.22.2`. These tools remain separate from the
inventory check.

Run from the repository root once the required objects are local.

```sh
mkdir -p build/call-pair-replay-tmp
export TMPDIR="$PWD/build/call-pair-replay-tmp"
python3 -B benchmarks/call-pairs/replay/verify_inventory.py
python3 -B -m unittest tests.oracle.test_call_pair_replay_inventory -v
python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_replay_inventory.py' -v
python3 -B scripts/verify-machine-call-component-evidence.py oracle/gcc/16.2.0/machine-call-component-v1/evidence.json
```

The inventory verifier disables lazy object fetching and Git transports. It
validates file commitments and both model bindings, and reports local object
availability separately. The default succeeds with the retained files and
machine objects even if the study commit or the optional external evidence is
unavailable. Missing objects are reported with the relevant commit, tree or
blob ID and a relative blob path where applicable. Missing machine history
fails the command. Add `--require-study-history` and
`--require-external-history` to require those additional objects and optional
files. The component verifier separately checks the content of its producer
and input blobs and validates the request and report. Run the existing component
verifiers in the ordinary checkout described above.

```sh
python3 -B scripts/verify-gcc-production-function-replay-evidence.py oracle/gcc/16.2.0/production-function-replay/evidence.json
python3 -B scripts/verify-machine-call-component-evidence.py oracle/gcc/16.2.0/external-call-component-v1/evidence.json
```

| Check or historical report | Expected result |
| --- | --- |
| Machine component | 15,376 physical sites, 11,174 internal positive sites, 4,202 unresolved sites, 12,844 canonical function records |
| Optional external component | 15,376 preserved source sites and 151 static import requests |
| Selected function replay | 3,269 exact starts of 3,273 eligible recoveries and 3,284 eligible reference starts, 4 false positives, 15 false negatives, 6 of 6 surviving identities |
| Historical call score | 8,905 raw recovered pairs, 6,894 eligible pairs, 5,536 known matches, 1,358 unknown edges, 2,011 exclusions, 0 proven fabrications and exact precision unavailable |

One local Linux x86-64 control using CPython 3.14.11 and Git 2.56.1 observed
14.247 s and 157,480 KiB peak child RSS for the machine verifier, 24.217 s and
255,164 KiB for the optional external verifier, and 12.513 s and 212,900 KiB
for selected function verification. Test discovery also passed locally on
CPython 3.12.13, the minor version targeted by #2129. Resource observations may
vary with the host, Git storage layout and competing work. The footprint of an
acquired pack and the cost of independent reproduction remain unmeasured. The historical
pair counts use incomplete references. The component site counts describe the
positive-witness and unresolved-site populations of those captures.

## Origins and redistribution review

Every file has an `origin` key in the inventory. That key assigns the evidence
of terms, handling and outstanding decisions in this table to the file. Each
row inherits the inventory's unresolved redistribution disposition. Local
byte verification assumes an already authorized copy.

| Origin key | Provenance, ownership, and evidence of terms | Acquisition or regeneration and outstanding decision |
| --- | --- | --- |
| `upstream-release-metadata` | GCC release signer, signed tag and public key. The lock authenticates these materials. Terms for redistribution of the retained copies are unresolved. | Obtain the key and tag through the sources in the lock and verify their pins before use. Review attribution and terms before including copies. |
| `project-build-record` | Project-authored locks, build recipe and records with upstream terms referenced in the source lock. Ownership and permission for the project-authored material remain unresolved. | Read the pinned records. Use the signed-source instructions and reproduce the locked build separately if authorized. Resolve project-code and record terms with the rights holder. |
| `gcc-driver-build` | Rich and stripped outputs of the locked GCC build. GCC's release uses file-specific notices and the lock records GPLv2, GPLv3, LGPLv3 and Runtime Library Exception 3.1 texts. The FSF copyright notice appears in the GCC version output. Applicable terms for all compiled portions and dependencies still require review. | Use the signed upstream archive and locked recipe to attempt bit-identical regeneration. Before redistributing either ELF, review the applicable notices and corresponding-source obligations for that binary. |
| `project-oracle` | Project tooling, reviewed exclusions and records derived from the GCC inputs. Ownership and terms for the project material and retained derived content remain unresolved. | Use the pinned oracle, manifest and dependency lock for authorized local checks. The artifact and oracle generation procedures describe regeneration from verified inputs. Resolve project and upstream-derived content rights. |
| `historical-score-capture` | Project model output, binding, qualification and score data derived from the GCC twins. Ownership and terms for the captures and any derived source material remain unresolved. | Use the pinned records. A rescore uses their exact historical model and inputs. Resolving capture rights and locating the exact exporter build for any fresh regeneration remain separate tasks. |
| `selected-export-profile` | Project-authored generation 17 profile pins. Ownership and permission remain unresolved. Ghidra's bundled dependency has its own notices. | Use the pinned profiles and the selected source identity for authorized investigation. Resolve project and bundled dependency terms separately before packaging. |
| `selected-function-capture` | Project and hosted-run model, logs, receipts, source inventory and measurement records, with contents derived from the GCC twins and repository history. Ownership and terms for the captured or embedded content remain unresolved. | Verify the pinned copy offline, or acquire the original run artifact where available and authorized. Review derived content, log privacy, and permissions before sharing. |
| `machine-call-capture` | Project request, evidence and positive-witness report from the producer above, with ELF- and oracle-derived contents. Ownership and terms remain unresolved. | Use the pinned retained files and historical objects. A new capture would need its own authority, exact bundle and producer, and fresh run record. Resolve producer code and captured-content rights separately. |
| `external-call-capture` | Project request, evidence and composition report based on the rich ELF and machine witnesses. Ownership and terms remain unresolved. | Use the optional retained files and both producer histories. Resolve terms for the composition and its source evidence before sharing. |

GCC's runtime exception applies where the applicable file notice invokes it.
The repository's public visibility and the
[separate synthetic fixture license](../../archival/LICENSE) supply no
permission for the inventory's inputs, historical project source blobs, or new
project code. The #2126 rights-holder decision, corresponding-source review,
and privacy review stay open.
[GCC copying terms](https://gcc.gnu.org/onlinedocs/gcc/Copying.html)

## Privacy-preserving review copies

Treat absolute paths in the retained bytes as opaque capture metadata. In
particular review request input `path` and `outputPath` fields, runtime
`bundleRoot` and `ghidraArchivePath`, producer JAR paths, build directories,
commands and environment values, ELF DWARF source paths, and exporter and
replay invocations and receipts. Review embedded repository identities and
author email addresses in raw commits, plus host and runner names, URLs,
environment variables, arguments, tokens and authentication data in logs.
The inventory emits relative file paths, counts, object IDs, and status.

For an authorized review copy, retain the original snapshot, relative filename,
stored and decoded lengths and hashes in a local record. Give the copy a
separate identity and record the redaction method, affected field names and
the copy's own length and SHA-256. Keep the unredacted values out of that
record and review the result before sharing. Keep originals immutable and
verify the originals with their existing commitments. The redacted copy is a
derived review artifact with its own digest.
