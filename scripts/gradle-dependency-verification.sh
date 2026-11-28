#!/usr/bin/env bash
# Regenerate or check gradle/verification-metadata.xml from scratch (#2044).
#
#   scripts/gradle-dependency-verification.sh update [gradle args...]
#   scripts/gradle-dependency-verification.sh check  [gradle args...]
#
# Both modes start from the same configuration-only seed, then let Gradle resolve
# every resolvable configuration of every project (the plugin classpath included)
# in two passes:
#   1. sha256,pgp: records signatures and trusted keys where keys are available;
#   2. sha256: adds a SHA-256 pin for every artifact, including signed ones.
# scripts/pin-gradle-trusted-keys.py then narrows each trusted key from Gradle's
# group-wide or regular-expression rule to the exact pinned components.
# Starting from scratch drops entries no longer resolved, so the result depends
# only on the build's dependency graph and the committed keyring.
#
# update fetches keys missing from gradle/verification-keyring.keys from Gradle's
# default key servers and exports the keyring, then disables key servers so
# verification never contacts them. check never contacts key servers and fails
# when the committed metadata differs from the regenerated file. Extra arguments,
# such as resolver retry properties, are passed to both Gradle invocations.
set -euo pipefail

cd "$(dirname "$0")/.."

mode=${1:-}
case $mode in
  update | check) shift ;;
  *) echo "usage: $0 update|check [gradle args...]" >&2; exit 2 ;;
esac

metadata=gradle/verification-metadata.xml
keyring=gradle/verification-keyring.keys
gradlew=${DECOMP_VERIFICATION_GRADLEW:-./gradlew}

mkdir -p build
work=$(mktemp -d "$PWD/build/gradle-dependency-verification.XXXXXX")
cp -- "$metadata" "$work/committed.xml"
if [[ -e $keyring ]]; then cp -- "$keyring" "$work/committed.keys"; fi
restore=1

finish() {
  local status=$?
  trap - EXIT
  if ((restore)); then
    cp -- "$work/committed.xml" "$metadata"
    if [[ -e $work/committed.keys ]]; then cp -- "$work/committed.keys" "$keyring"; else rm -f -- "$keyring"; fi
    rm -f -- gradle/verification-keyring.gpg
  fi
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
      <verify-signatures>true</verify-signatures>
      <keyring-format>armored</keyring-format>
      <key-servers enabled="$1"/>
   </configuration>
</verification-metadata>
EOF
}

generate() {
  local export_keys=()
  if [[ $mode == update ]]; then export_keys=(--export-keys); fi
  "$gradlew" --no-daemon --console=plain "$@" \
    --write-verification-metadata sha256,pgp "${export_keys[@]}" help
  "$gradlew" --no-daemon --console=plain "$@" \
    --write-verification-metadata sha256 help
  python3 -I -B scripts/pin-gradle-trusted-keys.py "$metadata"
}

if [[ $mode == update ]]; then
  seed true
  generate "$@"
  # Verification uses only the committed armored keyring. Gradle omits the
  # key-server element when it has its default (enabled) value.
  sed -i -e '/<key-servers enabled="true"\/>/d' \
    -e 's|^\( *\)<keyring-format>armored</keyring-format>$|&\n\1<key-servers enabled="false"/>|' "$metadata"
  if [[ $(grep -c '^ *<keyring-format>armored</keyring-format>$' "$metadata") != 1 ||
        $(grep -c '^ *<key-servers enabled="false"/>$' "$metadata") != 1 ]]; then
    echo "regenerated metadata lost the keyring or key-server setting" >&2; exit 1
  fi
  rm -f -- gradle/verification-keyring.gpg
  restore=0
  echo "Updated $metadata and $keyring; review the diff, then run: $0 check"
  exit 0
fi

seed false
generate "$@"
cp -- "$metadata" "$work/regenerated.xml"
if ! cmp -s "$work/committed.xml" "$work/regenerated.xml"; then
  diff -u --label "committed $metadata" --label "regenerated $metadata" \
    "$work/committed.xml" "$work/regenerated.xml" >&2 || true
  echo "Gradle dependency verification metadata is stale." >&2
  echo "Run scripts/gradle-dependency-verification.sh update, review the diff and commit it." >&2
  echo "See docs/gradle-dependency-verification.md." >&2
  exit 1
fi
echo "Gradle dependency verification metadata matches the resolved build."
