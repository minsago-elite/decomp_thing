#!/usr/bin/env bash
# Regenerate or check gradle/verification-metadata.xml (#2044).
#
#   scripts/gradle-dependency-verification.sh update [gradle args...]
#   scripts/gradle-dependency-verification.sh check  [gradle args...]
#
# update regenerates the file from scratch in two passes, each resolving every
# resolvable configuration of every project, plugin classpath included:
#   1. sha256,pgp --export-keys: records signature trust, fetches signing keys
#      the committed keyring lacks from Gradle's default key servers, and
#      re-exports gradle/verification-keyring.keys;
#   2. sha256: adds a SHA-256 pin for every artifact, signed ones included.
# scripts/gradle-verification-metadata.py finalize then adds the independently
# verified pins in gradle/verification-supplement.tsv, scopes every trusted key
# to exact pinned files, pins their detached signatures in
# gradle/verification-signatures.tsv and disables key servers. Key discovery
# happens only here. update ends with check in an empty Gradle home.
#
# check is hermetic with respect to keys and fails on any of:
#   1. strict resolution of every configuration, plus the plugin classpath,
#      through scripts/gradle-resolve-all.init.gradle.kts. Gradle's generator uses
#      lenient artifact views, so this pass makes resolution failures fatal. CI
#      runs it with an empty Gradle home.
#   2. a SHA-256-only regeneration whose artifact names and checksums, plus the
#      supplement, differ from the committed pins. Signature metadata isn't
#      compared, because it depends on key-server availability.
#   3. committed verification settings, trust rules or signature pins that
#      aren't exact.
# Extra arguments go to every Gradle invocation.
set -euo pipefail

cd "$(dirname "$0")/.."

mode=${1:-}
case $mode in
  update | check) shift ;;
  *) echo "usage: $0 update|check [gradle args...]" >&2; exit 2 ;;
esac

metadata=gradle/verification-metadata.xml
keyring=gradle/verification-keyring.keys
supplement=gradle/verification-supplement.tsv
signatures=gradle/verification-signatures.tsv
tool=(python3 -I -B scripts/gradle-verification-metadata.py)
gradle=("${DECOMP_VERIFICATION_GRADLEW:-./gradlew}" --no-daemon --console=plain "$@")

mkdir -p build
work=$(mktemp -d "$PWD/build/gradle-dependency-verification.XXXXXX")
cp -- "$metadata" "$work/committed.xml"
cp -- "$keyring" "$work/committed.keys"
cp -- "$signatures" "$work/committed.signatures"
restore=1

finish() {
  local status=$?
  trap - EXIT
  if ((restore)); then
    cp -- "$work/committed.xml" "$metadata"
    cp -- "$work/committed.keys" "$keyring"
    cp -- "$work/committed.signatures" "$signatures"
  fi
  rm -f -- gradle/verification-keyring.gpg
  rm -rf -- "$work"
  exit "$status"
}
trap finish EXIT

seed() {
  cat > "$metadata" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="https://schema.gradle.org/dependency-verification https://schema.gradle.org/dependency-verification/dependency-verification-1.3.xsd">
   <configuration>
      <verify-metadata>true</verify-metadata>
      <verify-signatures>$1</verify-signatures>
      <keyring-format>armored</keyring-format>
   </configuration>
</verification-metadata>
EOF
}

if [[ $mode == update ]]; then
  seed true
  "${gradle[@]}" --write-verification-metadata sha256,pgp --export-keys help
  "${gradle[@]}" --write-verification-metadata sha256 help
  "${tool[@]}" finalize "$metadata" "$supplement" \
    "${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1" "$signatures"
  restore=0
  rm -f -- gradle/verification-keyring.gpg
  # Check as CI does after a cache miss: with an empty Gradle home, where Gradle
  # reads files that a warm home's resolution cache skips.
  echo "Updated $metadata, $keyring and $signatures; checking with an empty Gradle home"
  GRADLE_USER_HOME="$work/empty-gradle-home" "$0" check "$@"
  exit
fi

# 1. Strict resolution against the committed metadata.
"${gradle[@]}" --dependency-verification=strict \
  --init-script scripts/gradle-resolve-all.init.gradle.kts help resolveAllConfigurations
# 2. SHA-256-only regeneration, without signature or key lookups.
seed false
"${gradle[@]}" --write-verification-metadata sha256 help
cp -- "$metadata" "$work/regenerated.xml"
cp -- "$work/committed.xml" "$metadata"
# 3. Compare artifact pins and validate the committed trust rules.
if ! "${tool[@]}" check "$metadata" "$work/regenerated.xml" "$supplement" "$signatures" "$keyring"; then
  echo "Gradle dependency verification metadata is stale or invalid." >&2
  echo "Run scripts/gradle-dependency-verification.sh update, review the diff and commit it." >&2
  echo "See docs/gradle-dependency-verification.md." >&2
  exit 1
fi
