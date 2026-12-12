# Gradle dependency verification

Every Gradle build in this repository verifies its dependencies against
[`gradle/verification-metadata.xml`](../gradle/verification-metadata.xml) in
[strict mode](https://docs.gradle.org/current/userguide/dependency_verification.html).
That includes local builds, every CI job and the archival image build. A resolved
artifact must match a pinned checksum, so a mismatch or a missing entry fails the
build. This covers plugins and their dependencies, the Kotlin compiler and build
tools, and the runtime and test classpaths of every project. Gradle Module, POM and
parent POM files are pinned too.

The Ghidra release archive and the frontend Node toolchain aren't Gradle
dependencies. Their own SHA-256 pins in `ghidra-bridge/build.gradle.kts` and
`scripts/frontend-node-sha256.txt` cover them.

## What the metadata pins

- **SHA-256 for every artifact.** Each artifact entry has exactly one SHA-256
  checksum, including signed ones. Gradle checks a declared checksum even when the
  artifact's signature is valid. The check rejects `<also-trust>`, which would admit
  an alternate checksum. Gradle parses the file without namespace processing, so
  the check validates the whole document the same way, against an allowlist of
  elements, attributes and their order. It rejects any prefixed or
  differently namespaced element, an unexpected root namespace, a repeated
  `<configuration>` or `<components>` section, an unknown element or attribute
  anywhere, stray text, comments, CDATA sections and document type declarations.
  That way no component can hide from the check while Gradle still reads it.
  Gradle reads each text callback of a setting on its own, so a setting's source
  must be one literal, such as `true`. A CDATA boundary, entity or character
  reference would split it.
- **Independently verified supplements.** On a clean Gradle home, Gradle reads
  some BOM, parent POM and `.module` files that its metadata generator records
  only in some runs. Most belong to versions that conflict resolution evicts
  later. [`gradle/verification-supplement.tsv`](../gradle/verification-supplement.tsv)
  pins them with their evidence and their signer. It currently pins 8 files:
  - `kotlinx-coroutines-bom-1.8.0.pom`;
  - `jackson-base-2.21.5.pom`;
  - the JUnit BOM `.module` files for 5.8.0-M1, 5.12.2, 5.13.1 and 5.14.1;
  - the JUnit BOM POMs for 5.10.1 and 5.14.1.

  For each file:
  - the bytes from Maven Central, the Google Maven Central mirror and Gradle's own
    download were identical;
  - they matched Maven Central's published `.sha256` and `.sha1`;
  - gpg verified the detached signature against the signer's key.

  Each file also gets exact-file trust for its signer. The Jackson and JUnit
  keys, and the Kotlin Libraries Release signing subkey, are in the committed
  keyring.
- **Exact signer and signature bytes.** Each signed file has an exact group,
  name, version, filename and signing fingerprint in the verification XML.
  `gradle/verification-signatures.tsv` pins the detached signature's SHA-256.
  During admission, GnuPG reads the key packets in the committed armored ring,
  verifies the detached signature over the checksum-pinned bytes and reports
  both the full signing fingerprint and its primary key. A missing signature, an unknown signer, or a
  different trusted key signing this file fails admission.
- **Checksum-only exception.** `gradle/verification-unsigned.tsv` records
  the exact checksum and reason for the Kotlin JVM Gradle plugin marker POM.
  Removing both a trusted-key rule and its signature entry still fails unless
  the file's identity and checksum match a reviewed exception.
- **Configuration-specific versions.** The root and Ghidra bridge each have
  a project and a buildscript lockfile. The root compiler classpath selects
  Kotlin build tools 2.4.0 and ABI validation selects 2.4.21. Gradle's normal
  online repository order remains Plugin Portal then Maven Central for plugins,
  and Maven Central for project dependencies.

## Updating the metadata

Use Java 21, GnuPG and the repository wrapper. Change the dependency declarations
and authenticate the upstream release checksum and signing fingerprint. For a
new signer, compare the full fingerprint with an independent publisher record
before adding the public key to `gradle/verification-keyring.keys`. Record the
evidence alongside the dependency change. Add a checksum-only exception only
when the publisher supplies no detached signature.

For each changed pin, download the published file and its detached signature
independently of Gradle, using the repository that served the coordinate and
the URL named in its Gradle Module metadata when one is present. Check the
HTTPS redirect destination, byte length, SHA-256 and full signing fingerprint.
The Plugin Portal's Kotlin JVM 2.4.0 marker has SHA-256 prefix
`28c2750437b41957` and returns HTTP 404 for its signature. Maven Central serves
a different signed marker at that coordinate, with prefix `d0bdc80cf58cfe20`.
The plugin implementation's module bytes match across both repositories, but
the Portal signature starts with `ed17323ffc5d8da7` and Central's starts with
`7ef60661c2748f16`. Refreshing an existing release refuses a changed detached
signature until its provenance is reviewed. For an unchanged artifact whose
signer the generator omits, the updater carries forward its exact reviewed
signer and rechecks the artifact checksum, signature checksum and signature.

Run the update and review its diff.

```sh
scripts/gradle-dependency-verification.sh update
git diff -- '*gradle.lockfile' 'gradle/verification-*' gradle/resolution-graphs.sha256
```

The script stages the working source under `build/` and obtains candidate bytes
in a new Gradle home. It refreshes the project and plugin locks, generates
SHA-256 and PGP metadata offline, and verifies every proposed
signature against the pre-existing keyring. A second clean resolution checks
the candidate policy before the script copies it back. Compare each changed
coordinate, checksum, signer and graph with the intended release. If Gradle
reads a parent POM or BOM that its generator omits, independently verify that
file and record its identity and evidence in `gradle/verification-supplement.tsv`.

## Staleness check in CI

`scripts/gradle-dependency-verification.sh check` strictly resolves every
resolvable configuration in each project and both buildscript classpaths. The
per-configuration reports include component identities, requested and selected
dependency edges, selected variants and SHA-256 values of external files.
`gradle/resolution-graphs.sha256` pins the digest of each complete report.
The online and exclusive-offline paths use the same expected reports.

The check verifies all artifact and signature bytes and compares a freshly
generated SHA-256 inventory plus the supplemental pins to the committed
inventory. A missing, extra or changed pin fails. The metadata generator runs
in a repository-local copy so ordinary builds keep using the checked-in policy.
To retain the complete graph reports from an individual strict resolution, run

```sh
DECOMP_GRADLE_RESOLUTION_REPORT="$PWD/build/resolution-reports" \
  ./gradlew --no-daemon --dependency-verification=strict \
    --init-script scripts/gradle-resolve-all.init.gradle.kts help resolveAllConfigurations
```

## Archival image dependency repository

The archival image build used to resolve every plugin and dependency from Maven
Central inside BuildKit, on every hosted run. Under concurrent CI load, that hit
HTTP 429 throttling (#2013). It now resolves from a verified repository instead.

A copy of Gradle's own dependency cache isn't safe to reuse. Gradle verifies the
POM, Gradle Module and jar files it reads, but its serialized resolution metadata
(`modules-2/metadata-*`) supplies parts of the dependency graph without an
independent checksum. Version listings carry the same risk. An altered version listing previously changed which signed
`kotlin-build-tools-impl` release Gradle selected. The repository validator now
rejects that listing and configuration-specific locks retain the selected
version even when the listing omits 2.4.21. Run
`scripts/test-gradle-locked-resolution.sh <verified-repository>` to exercise
both checks with the actual pinned Kotlin artifacts.

The verified repository holds only bytes that the committed metadata determines:

- `scripts/gradle-verification-metadata.py build-repository` copies each pinned
  artifact from a Gradle cache's `files-2.1` tree into a new Maven-layout
  repository. It keeps only bytes whose SHA-256 matches the pin, plus exactly the
  detached signatures in `gradle/verification-signatures.tsv`, checked against
  their pinned SHA-256. A file is placed at the URL its pinned Gradle Module file
  declares. Each module gets a `maven-metadata.xml` listing exactly its pinned
  versions. A `verified-repository.sha256` manifest lists every file.
- `validate-repository` requires a repository to equal that layout byte for byte:
  no extra, missing or altered file, including signatures. It prints the manifest
  digest. The repository's own manifest isn't trusted, so a replaced entry with a
  matching manifest still fails. It runs before every use.
  So the repository's origin doesn't matter: a restored cache entry, an artifact
  handed between jobs, or the image build context.
- `scripts/gradle-verified-repository.init.gradle.kts` makes the repository the
  only plugin and dependency repository, and has Gradle look for Gradle Module
  files before POMs. Gradle reads every POM, `.module` file and jar from it
  directly and doesn't cache file-repository metadata, so the graph comes only
  from verified bytes. Strict verification checks each artifact again as Gradle
  uses it.

This isn't a new dependency source or mirror. Its contents are the declared
repositories' artifacts, accepted only when they match the committed checksums.

How CI uses it:

1. The `gradle-dependency-verification` job restores the repository with
   `actions/cache/restore` on every event. The key hashes the verification
   metadata, the wrapper properties, `settings.gradle.kts` and the repository
   tool. On a hit, the job validates the repository and runs `check` offline,
   with the repository as its only source. On a miss, `check` resolves from the
   declared repositories with the archival retry window, and the job builds and
   validates a repository from that resolution.
2. `actions/cache/save` publishes the repository only on a `push` to
   `refs/heads/master`, and only when the exact key wasn't already present. A
   pull request never saves an entry, and a restored entry is trusted only after
   `validate-repository` accepts it.
3. The job uploads the repository as an artifact named for the run attempt and
   kept for 30 days, Actions' rerun window, and exposes its ID as a job output.
   `archival-ghidra` needs this job, downloads that artifact by ID and validates
   it. A full rerun uploads a new attempt's artifact rather than colliding with
   the earlier one. Rerunning only `archival-ghidra` reuses the earlier job's output
   and artifact.
   `scripts/validate-archival-docker.sh` then passes it to `docker build` as the
   named context `archival-gradle-repository`, accepting only a normalized
   directory beneath the repository's `build/` that contains the manifest.
4. The Dockerfile bind-mounts the context read-only.
   `scripts/archival-gradle-install.sh` validates the repository against the
   committed metadata inside the image, which puts the manifest digest in the
   captured build log, then runs `installDist` with the init script and
   `--dependency-verification=strict`. That build isn't `--offline`, because
   `fetchGhidra` downloads its hash-locked archive, but no other repository is
   left for dependency resolution. Without the named context, the Dockerfile's
   empty `FROM scratch` stage of the same name is mounted, and the build resolves
   from the declared repositories as before.

`actions/cache` and the artifact actions stage archives under `RUNNER_TEMP`, as
every cached path in these workflows does. The repository, the Gradle homes and
every Gradle output stay beneath the workspace `build/` directory.

## Local controls

With project and buildscript locking enabled, the online and exclusive-offline
runs produced 39 byte-identical reports. The locked repository admitted 206
artifacts and 205 verified detached signatures, with manifest SHA-256
`0313d4ae4d4418407dcdabfd69173b1429c0d3f23444f9810a281cae9870ece1`.
The locked generator and a clean strict build both dropped four previously
read Kotlin serialization 1.9.0 metadata files. Independent HTTPS downloads
from the declared publication endpoints matched all 206 artifact digests and
all 205 detached signature digests.

The following results were recorded during development before dependency
locking. Each scratch checkout and its Gradle home were beneath `build/`.

| Control | Result |
|---|---|
| Strict `help` in an empty Gradle home, before any supplement | Failed on `kotlinx-coroutines-bom-1.8.0.pom` |
| Lenient `help resolveAllConfigurations` in an empty Gradle home, with only the Kotlin BOM supplemented | Listed 7 more unpinned files, now the other supplement entries |
| `update` from an empty Gradle home, ending with `check` in another empty home | Passed: 210 pinned artifacts, 8 of them supplemental, and 209 exact trusted-key rules, each with a pinned signature. The two artifact-level `<pgp>` entries became exact-file rules. |
| A wrong SHA-256 for a signed jar, an unsigned-key jar or the Kotlin plugin jar | Each failed with `Dependency verification failed` |
| Upgrading `commons-compress` to the signed but unpinned 1.27.1 | Failed |
| Adding the signed but unpinned `commons-compress-1.28.0-sources.jar` at a pinned coordinate | Failed with these exact-file rules; passed with the earlier coordinate-only rules |
| Exclusive, offline `help resolveAllConfigurations` from the verified repository in an empty home | Passed. The module graph of every configuration matched the online resolution. |
| Repository with an altered POM or `.module` | `validate-repository` failed, and strict Gradle failed |
| Repository whose `kotlin-build-tools-impl` listing drops 2.4.21 (before configuration locking) | `validate-repository` failed. Without it, strict Gradle passed but selected 2.4.0, a different graph. |
| Repository with an unpinned version directory, or a planted `modules-2/metadata-2.107` index | `validate-repository` failed. Gradle ignored both. |
| `archival-gradle-install.sh` with the verified repository and a fresh Gradle home | `installDist` passed. The writable cache gained only Gradle's own copies of the two files whose `.module` URL differs from their name. |
| `check --offline` from the validated repository in an empty Gradle home, the CI cache-hit path | Passed |
| The CI cache-miss sequence, each step with its own empty Gradle home: online `check`, then `build-repository`, `validate-repository` and the image's `archival-gradle-install.sh`, Ghidra download included, then the offline cache-hit `check` | All passed: 210 pinned artifacts and 209 pinned signatures, `airbase-112.pom.asc` and `apache-35.pom.asc` included, manifest `e809b5a2…` |
| `<also-trust>` or an extra `<sha512>` in an artifact entry | `check` failed |
| An alternate checksum in a prefixed component, a component in another namespace or a second `<components>` section; a second `<configuration>`; a prefixed root; an unknown attribute; a comment; stray text | `check` failed on each |
| An artifact-level `<pgp>` entry in Gradle's output | `finalize` made it an exact-file rule with a pinned signature. A repository without that `.asc` failed `validate-repository`, and a committed file that kept the `<pgp>` failed `check`. |
| `finalize` when the cache lacks a signature the committed list requires | Failed instead of dropping it |
| `finalize` on a generated artifact-level `<pgp>` entry whose `.asc` isn't in the cache | Failed without writing either file |
| `verify-signatures` split by CDATA, a character reference or an entity, padded, empty or wrapped in CDATA | `check` failed on each |
| Strict `test --tests decompengine.builtin.BuiltinJournalTest` from an empty Gradle home | Passed: 11 tests, no skips |
| A dropped or substituted `.asc`, or an extra one, in a repository whose own manifest was rewritten to match | `validate-repository` failed |
