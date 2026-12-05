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
- **Signatures where a key is available.** `verify-signatures` is on. When an
  artifact's signing key is in
  [`gradle/verification-keyring.keys`](../gradle/verification-keyring.keys), Gradle
  verifies the signature as well as the checksum.
- **Trusted keys scoped to exact files, with pinned signatures.** Gradle's
  generator groups trusted keys by group or by regular expression, for example
  `^org[.]junit($|([.].*))`. Under such a rule, a correctly signed but unpinned
  version, classifier or metadata file would pass on its signature alone.
  `scripts/gradle-verification-metadata.py finalize` rewrites every trusted key as
  exact group, name, version and file entries for pinned files that have a
  detached signature. It also turns each artifact-level `<pgp>` entry that Gradle
  writes, such as those for `airbase-112.pom` and `apache-35.pom`, into an
  exact-file trusted-key rule, and committed metadata may not keep one. `finalize`
  fails rather than drop a signature that Gradle recorded for an artifact, or one
  that the committed list already requires. [`gradle/verification-signatures.tsv`](../gradle/verification-signatures.tsv)
  pins the SHA-256 of each of those `.asc` files, so a repository can't drop or
  replace a signature that a rule relies on. The file has no `<trust>` entries and
  no wildcard or regular-expression trust.
- **Unavailable keys are ignored, not trusted.** An `ignored-key` entry is a
  signing key that Gradle's default key servers couldn't supply when the metadata
  was generated. Gradle then doesn't check that signature, and the artifact still
  needs its SHA-256 pin. Key-server availability varies between runs, so `update`
  can move keys between the keyring and the ignored list.
- **No key-server or repository traffic for verification.** `key-servers` is
  disabled and `keyring-format` is `armored`, so verification only reads the
  committed keyring. The build's declared repositories are unchanged: the Gradle
  Plugin Portal for plugins, and Maven Central.

## Updating the metadata

Update the metadata whenever a change adds, removes or upgrades a plugin or
dependency, or changes how a configuration resolves. A build that resolves an
unpinned artifact fails with `Dependency verification failed`.

1. Make the dependency change.
2. Regenerate the metadata from scratch, with an empty Gradle home beneath
   `build/`:

   ```sh
   GRADLE_USER_HOME="$PWD/build/gradle-verification-home" \
     scripts/gradle-dependency-verification.sh update
   ```

   This runs two passes, `--write-verification-metadata sha256,pgp --export-keys`
   and then `--write-verification-metadata sha256`. Each resolves every resolvable
   configuration of every project, including the plugin classpath. The first pass
   fetches signing keys that the committed keyring doesn't have from Gradle's
   default key servers and re-exports the keyring. Key discovery happens only in
   this mode. `finalize` then merges the supplement, scopes the trusted keys to
   exact files, pins their detached signatures from the Gradle home and disables
   key servers. Finally, `update` runs `check` in a fresh, empty Gradle home, as CI
   does after a cache miss.
3. If that check's strict resolution fails because a file has no entry, the
   generator missed a file that Gradle reads. To list every such file at once, run
   `./gradlew --no-daemon --dependency-verification=lenient --init-script
   scripts/gradle-resolve-all.init.gradle.kts help resolveAllConfigurations` with an
   empty Gradle home. Verify each file independently, as for the existing entries.
   Add it to `gradle/verification-supplement.tsv` with its signer and evidence,
   and run `update` again.
4. Review the diff of `gradle/verification-metadata.xml`,
   `gradle/verification-keyring.keys`, `gradle/verification-signatures.tsv` and
   the supplement. Check each new
   coordinate and checksum against the upstream release, and each new key
   fingerprint against the publisher's documented signing key.
5. Commit the metadata, keyring, signature list, supplement and dependency change
   together, and reference the issue.

Both modes use `./gradlew --no-daemon` and honor `GRADLE_USER_HOME`. Extra
arguments, such as resolver retry properties, go to every Gradle invocation.

Don't run `--write-verification-metadata` by hand on the committed file. Gradle
updates it incrementally, keeps entries the build no longer uses, and brings back
group-wide trusted keys, which the check rejects.

## Staleness check in CI

The `gradle-dependency-verification` job in `.github/workflows/ci.yml` runs
`scripts/gradle-dependency-verification.sh check` on every pull request and every
master push, with an empty Gradle home. `check` doesn't contact key servers, and it
fails on any of these:

1. **Strict resolution.** `scripts/gradle-resolve-all.init.gradle.kts` resolves
   every resolvable configuration of every project with
   `--dependency-verification=strict`, and `help` resolves the plugin classpath.
   Gradle's metadata generator resolves through lenient artifact views, so this
   pass is what makes a resolution failure, or a file the generator missed, fail
   the check. In an empty home it also catches files that Gradle reads only on a
   cold resolution, such as the evicted BOM above.
2. **Artifact pins.** A SHA-256-only regeneration from a configuration-only seed,
   plus the supplement, must contain exactly the committed artifact names and
   checksums. Signature metadata isn't compared, because which keys can be fetched
   varies between runs. The check reports each missing, extra or changed pin.
3. **Settings and trust rules.** `verify-metadata` and `verify-signatures` must be
   on, key servers off and the keyring armored. The whole document must pass the
   allowlist above, so it has no `<trust>`, `<also-trust>` or artifact-level
   `<pgp>` entries. Every trusted-key rule must name exactly a group,
   name, version and file that the metadata pins by SHA-256. Every trusted key must
   be in the committed keyring, and `gradle/verification-signatures.tsv` must list
   exactly the trusted files.

## Archival image dependency repository

The archival image build used to resolve every plugin and dependency from Maven
Central inside BuildKit, on every hosted run. Under concurrent CI load, that hit
HTTP 429 throttling (#2013). It now resolves from a verified repository instead.

A copy of Gradle's own dependency cache isn't safe to reuse. Gradle verifies the
POM, Gradle Module and jar files it reads, but its serialized resolution metadata
(`modules-2/metadata-*`) supplies parts of the dependency graph without an
independent checksum. Version listings carry the same risk. The build resolves
`kotlin-build-tools-impl` through a version range. Because 2.4.0 and 2.4.21 are
both pinned, an altered version listing can change the selected version while
strict verification still passes. The local controls below demonstrate this.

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

These checks ran in scratch copies of the repository beneath `build/`, each with
its own Gradle home there:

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
| Repository whose `kotlin-build-tools-impl` listing drops 2.4.21 | `validate-repository` failed. Without it, strict Gradle passed but selected 2.4.0, a different graph. |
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
