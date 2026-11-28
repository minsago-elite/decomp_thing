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
  artifact's signature is valid.
- **Independently verified supplements.** Gradle sometimes reads a file that its
  metadata generator doesn't record reliably.
  [`gradle/verification-supplement.tsv`](../gradle/verification-supplement.tsv)
  pins those files and records the evidence for each one. Today it pins
  `kotlinx-coroutines-bom-1.8.0.pom`. The Kotlin plugin classpath imports that BOM
  before conflict resolution selects 1.9.0, so Gradle parses and verifies it on a
  clean Gradle home, but the generator recorded it in some runs and missed it in
  others. Its SHA-256 was checked against Maven Central's published `.sha256` and
  `.sha1`, against identical bytes from a second mirror and from the Gradle Plugin
  Portal, and against a gpg-verified signature from the Kotlin Libraries Release
  key.
- **Signatures where a key is available.** `verify-signatures` is on. When an
  artifact's signing key is in
  [`gradle/verification-keyring.keys`](../gradle/verification-keyring.keys), Gradle
  verifies the signature as well as the checksum.
- **Trusted keys scoped to exact files.** Gradle's generator groups trusted keys by
  group or by regular expression, for example `^org[.]junit($|([.].*))`. Under such
  a rule, a correctly signed but unpinned version, classifier or metadata file
  would pass on its signature alone. `scripts/gradle-verification-metadata.py
  finalize` rewrites every trusted key as exact group, name, version and file
  entries for files that the metadata also pins by SHA-256. The file has no
  `<trust>` entries and no wildcard or regular-expression trust.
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
   exact files and disables key servers. Finally, `update` runs `check`.
3. If `check` fails on a strict resolution because a file has no entry, but
   regeneration doesn't add it, verify that file independently, add it to
   `gradle/verification-supplement.tsv` with the evidence, and run `update` again.
4. Review the diff of `gradle/verification-metadata.xml`,
   `gradle/verification-keyring.keys` and the supplement. Check each new
   coordinate and checksum against the upstream release, and each new key
   fingerprint against the publisher's documented signing key.
5. Commit the metadata, keyring, supplement and dependency change together, and
   reference the issue.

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
   on, key servers off and the keyring armored. There must be no `<trust>`
   entries. Every trusted-key rule must name exactly a group, name, version and
   file that the metadata pins by SHA-256, and every trusted key must be in the
   committed keyring.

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
  repository. It keeps only bytes whose SHA-256 matches the pin. A file is placed
  at the URL its pinned Gradle Module file declares. Each module gets a
  `maven-metadata.xml` listing exactly its pinned versions. The only unpinned
  files are detached `.asc` signatures of pinned files. Gradle uses those only to
  check a signature, and still checks the SHA-256, so a bad signature file can
  only fail the build. A `verified-repository.sha256` manifest lists every file.
- `validate-repository` requires a repository to equal that layout byte for byte,
  with no extra files, and prints the manifest digest. It runs before every use.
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
3. The job uploads the repository as a one-day artifact. `archival-ghidra` needs
   this job, downloads the artifact and validates it.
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
| `help` with `--dependency-verification=strict` in an empty Gradle home, before the supplement | Failed on `kotlinx-coroutines-bom-1.8.0.pom` |
| `update` then `check` in an empty Gradle home, after the supplement | Passed: 203 pinned artifacts, 1 of them supplemental, and 162 exact trusted-key rules |
| A wrong SHA-256 for a signed jar, an unsigned-key jar or the Kotlin plugin jar | Each failed with `Dependency verification failed` |
| Upgrading `commons-compress` to the signed but unpinned 1.27.1 | Failed |
| Adding the signed but unpinned `commons-compress-1.28.0-sources.jar` at a pinned coordinate | Failed with these exact-file rules; passed with the earlier coordinate-only rules |
| Exclusive, offline `help resolveAllConfigurations` from the verified repository in an empty home | Passed. The module graph of every configuration matched the online resolution. |
| Repository with an altered POM or `.module` | `validate-repository` failed, and strict Gradle failed |
| Repository whose `kotlin-build-tools-impl` listing drops 2.4.21 | `validate-repository` failed. Without it, strict Gradle passed but selected 2.4.0, a different graph. |
| Repository with an unpinned version directory, or a planted `modules-2/metadata-2.107` index | `validate-repository` failed. Gradle ignored both. |
| `archival-gradle-install.sh` with the verified repository and a fresh Gradle home | `installDist` passed. The writable cache gained only Gradle's own copies of the two files whose `.module` URL differs from their name. |
| `check --offline` from the validated repository in an empty Gradle home, the CI cache-hit path | Passed |
