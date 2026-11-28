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

- **SHA-256 for every artifact.** Each component entry has a SHA-256 checksum for
  each artifact, including signed ones. Gradle checks a declared checksum even when
  the artifact's signature is valid.
- **Signatures where a key is available.** `verify-signatures` is on. When an
  artifact's signing key is in
  [`gradle/verification-keyring.keys`](../gradle/verification-keyring.keys), Gradle
  verifies the signature as well as the checksum.
- **Trusted keys scoped to exact components.** Gradle's generator groups trusted
  keys by group or by regular expression, for example `^org[.]junit($|([.].*))`.
  Under such a rule, a correctly signed but unpinned version would pass on its
  signature alone. `scripts/pin-gradle-trusted-keys.py` rewrites every trusted key
  as exact group, name and version entries for components that the file also pins
  by checksum. The file has no `<trust>` entries and no wildcard or
  regular-expression trust.
- **Unavailable keys are ignored, not trusted.** The 9 `ignored-key` entries are
  signing keys that Gradle's default key servers couldn't supply when the metadata
  was generated, including keys that sign Kotlin and kotlinx artifacts. An ignored
  key only means Gradle doesn't try to check that signature. Those artifacts still
  need their SHA-256 pins.
- **No key-server or repository traffic for verification.** `key-servers` is
  disabled and `keyring-format` is `armored`, so verification only reads the
  committed keyring. The build's repositories are unchanged: the Gradle Plugin
  Portal for plugins, and Maven Central.

## Updating the metadata

Update the metadata whenever a change adds, removes or upgrades a plugin or
dependency, or changes how a configuration resolves. A build that resolves an
unpinned artifact fails with `Dependency verification failed`.

1. Make the dependency change.
2. Regenerate the metadata from scratch:

   ```sh
   scripts/gradle-dependency-verification.sh update
   ```

   This runs two passes, `--write-verification-metadata sha256,pgp --export-keys`
   and then `--write-verification-metadata sha256`. Each resolves every resolvable
   configuration of every project, including the plugin classpath. It fetches only
   the signing keys that the committed keyring doesn't have, from Gradle's default
   key servers, and re-exports the keyring. Then it scopes the trusted keys to
   exact components and disables key servers again. Starting from scratch drops
   entries the build no longer resolves.
3. Review the diff of `gradle/verification-metadata.xml` and
   `gradle/verification-keyring.keys`. Check each new coordinate and checksum
   against the upstream release, and each new key fingerprint against the
   publisher's documented signing key. A new `ignored-key` means that signature
   isn't checked, so prefer adding the key's public half to the keyring when the
   publisher documents it.
4. Confirm that the result is reproducible:

   ```sh
   scripts/gradle-dependency-verification.sh check
   ```

5. Commit the metadata, the keyring and the dependency change together, and
   reference the issue.

Both modes use `./gradlew --no-daemon` and honor `GRADLE_USER_HOME`. To keep every
file under the repository root, point `GRADLE_USER_HOME` at a directory beneath
`build/`. Extra arguments, such as resolver retry properties, go to both Gradle
invocations.

Don't run `--write-verification-metadata` by hand on the committed file. Gradle
updates it incrementally, keeps entries the build no longer uses, and restores
group-wide trusted keys, so the CI check would fail.

## Staleness check in CI

The `archival-ghidra` job in `.github/workflows/ci.yml` runs
`scripts/gradle-dependency-verification.sh check` on every pull request and every
master push. Check mode builds the same configuration-only seed as update mode, but
with key servers disabled. It regenerates the file from scratch, using the
committed keyring, and fails with a unified diff if the result differs from the
committed file in any way: a missing entry, a changed checksum or signature
decision, a trusted key, or an entry the build no longer resolves.

Comparing a full regeneration covers configurations that no CI task happens to
resolve, as well as entries that are no longer used. Gradle's strict mode then
fails any build that resolves an unpinned artifact, in CI and locally.

## Archival image dependency cache

Before this change, the archival image build resolved every plugin and dependency
from Maven Central inside BuildKit, on every hosted run. Under concurrent CI load,
that hit HTTP 429 throttling (#2013). It now reuses a dependency cache:

1. `actions/cache/restore` restores `build/archival-gradle-ro-cache` on every
   event. Its key is the runner OS and architecture plus a hash of the
   verification metadata, the Gradle wrapper properties and `settings.gradle.kts`.
   The restore action never saves an entry.
2. The staleness check runs with a fresh Gradle home at
   `build/archival-gradle-home`. On an exact cache hit, it uses the restored
   directory as Gradle's read-only dependency cache (`GRADLE_RO_DEP_CACHE`). On a
   miss, it resolves from the declared repositories, with the archival retry window,
   and its `caches/modules-2` becomes the seed. Lock files and `gc.properties` are
   removed, as Gradle's read-only cache layout requires.
3. `scripts/validate-archival-docker.sh` passes the directory to `docker build`
   as the named context `archival-gradle-ro-cache`. It accepts only a directory
   beneath the repository's `build/` that contains `modules-2`. The Dockerfile
   bind-mounts that context read-only, and `scripts/archival-gradle-install.sh`
   sets `GRADLE_RO_DEP_CACHE` only when the mount has a `modules-2` directory and
   the build context has verification metadata. The install script prints the
   seed's file count and content digest, so they appear in the captured image
   build log. It also passes `--dependency-verification=strict`, so a property
   can't relax verification. Without the named context, the Dockerfile's empty
   `FROM scratch` stage of the same name is mounted, and the build resolves from
   the declared repositories as before.
4. `actions/cache/save` publishes the directory only on a `push` to
   `refs/heads/master`, only after the image build has passed, and only when the
   exact key wasn't already present. A pull request can restore entries saved by
   master but never saves one.

Gradle never writes to a read-only cache. Strict verification checks every
artifact the image build takes from it against the committed metadata, as it does
for an artifact downloaded from a repository. A cache entry therefore can't add or
substitute a plugin or dependency. At most, it can supply an artifact that fails
verification and so fails the build. Resolution descriptors in the cache are
covered too. A descriptor that pointed at an unpinned version or module would
need an artifact with no checksum entry. The exact-component trusted keys mean a
valid signature doesn't stand in for that entry.

`actions/cache` stages its archive under `RUNNER_TEMP` while it saves or restores,
as it does for every other cached path in these workflows. The cached directory
itself, the Gradle home and every Gradle output stay beneath the workspace
`build/` directory.

## Local controls

These checks were run on a scratch copy of the repository beneath `build/`:

- A changed SHA-256 for a signed artifact (`commons-compress-1.28.0.jar`), an
  unsigned-key artifact (`kotlin-stdlib-2.4.0.jar`) and the Kotlin Gradle plugin
  jar each failed resolution with `Dependency verification failed`.
- Upgrading `commons-compress` to 1.27.1, which is correctly signed by a trusted
  key but isn't pinned, failed resolution.
- With `commons-compress-1.28.0.jar` corrupted in a read-only cache, an offline
  resolution of `runtimeClasspath` failed with `Dependency verification failed`.
- An offline `installDist` passed in a fresh Gradle home whose only dependency
  source was a read-only cache. That cache was built from a Gradle home that had
  run only the metadata generation passes. No artifact landed in the writable
  cache, so the seed alone covers the image build's dependency resolution under
  strict verification.
- `./gradlew --no-daemon build -x test` passed under strict verification.

A read-only cache path must be normalized. Gradle's artifact transforms reject a
`GRADLE_RO_DEP_CACHE` that contains `..`, so `scripts/validate-archival-docker.sh`
refuses one.
