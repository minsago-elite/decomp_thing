#!/usr/bin/env bash
# Maintain exact Gradle artifact and graph identities (#2044).
# Usage: scripts/gradle-dependency-verification.sh check|update [gradle args...]
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
unset GRADLE_RO_DEP_CACHE
mode=${1:-}
case $mode in
  update | check) shift ;;
  *) echo "usage: $0 update|check [gradle args...]" >&2; exit 2 ;;
esac

mkdir -p build
work=$(mktemp -d "$root/build/gradle-dependency-verification.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Gradle reads and writes verification-metadata.xml in the project directory.
# Generate in an isolated copy so a concurrent ordinary build always sees the
# committed policy, even if this process is interrupted during regeneration.
mkdir "$work/project"
git ls-files -z --cached --others --exclude-standard |
  while IFS= read -r -d '' file; do
    if [[ -f $file || -L $file ]]; then printf '%s\0' "$file"; fi
  done | tar -cf - --null -T - | tar -xf - -C "$work/project"
wrapper=$(realpath "${DECOMP_VERIFICATION_GRADLEW:-./gradlew}")
cd "$work/project"
metadata=gradle/verification-metadata.xml
keyring=gradle/verification-keyring.keys
supplement=gradle/verification-supplement.tsv
signatures=gradle/verification-signatures.tsv
graphs=gradle/resolution-graphs.sha256
tool=(python3 -I -B scripts/gradle-verification-metadata.py)
gradle=("$wrapper" --no-daemon --no-build-cache --no-configuration-cache --console=plain "$@")
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$work/gradle-home}"
repository=${DECOMP_GRADLE_VERIFIED_REPOSITORY:-}
export DECOMP_GRADLE_RESOLUTION_REPORT="$work/resolution"

seed() {
  cat > "$metadata" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="https://schema.gradle.org/dependency-verification https://schema.gradle.org/dependency-verification/dependency-verification-1.3.xsd">
   <configuration>
      <verify-metadata>true</verify-metadata>
      <verify-signatures>$1</verify-signatures>
      <keyring-format>armored</keyring-format>
      <key-servers enabled="false"/>
   </configuration>
</verification-metadata>
XML
}

resolve_all() {
  "${gradle[@]}" --dependency-verification=strict --init-script scripts/gradle-resolve-all.init.gradle.kts \
    help resolveAllConfigurations
  (export LC_ALL=C; cd "$DECOMP_GRADLE_RESOLUTION_REPORT" && sha256sum */*.tsv) > "$work/graphs.sha256"
}

if [[ $mode == update ]]; then
  # Obtain candidate bytes from the declared repositories and verify them using
  # the existing keyring. Adding a new key requires separate fingerprint review.
  unset DECOMP_GRADLE_VERIFIED_REPOSITORY
  repository=
  export GRADLE_USER_HOME="$work/update-gradle-home"
  # Fetch candidate files and detached signatures under the existing policy.
  # Gradle's metadata generator can contact key servers even when disabled in
  # the XML. Run both generation passes offline after acquisition.
  "${gradle[@]}" --dependency-verification=lenient --write-locks \
    --init-script scripts/gradle-resolve-all.init.gradle.kts help resolveAllConfigurations
  seed true
  "${gradle[@]}" --offline --write-verification-metadata sha256,pgp help
  "${gradle[@]}" --offline --write-verification-metadata sha256 help
  "${tool[@]}" finalize "$metadata" "$supplement" "$GRADLE_USER_HOME/caches/modules-2/files-2.1" \
    "$signatures" "$root/$metadata"
  resolve_all
  cp -- "$work/graphs.sha256" "$graphs"
  rm -rf -- "$DECOMP_GRADLE_RESOLUTION_REPORT"
  export GRADLE_USER_HOME="$work/empty-gradle-home"
fi

# CI also names the eventual output directory on a miss. An existing directory
# must be admitted before Gradle loads a plugin, and used exclusively.
if [[ -n $repository && -e $repository ]]; then
  "${tool[@]}" validate-repository "$metadata" "$signatures" "$repository"
  has_offline=false
  has_repository_script=false
  for argument in "${gradle[@]}"; do
    case $argument in
      --offline) has_offline=true ;;
      scripts/gradle-verified-repository.init.gradle.kts) has_repository_script=true ;;
    esac
  done
  if ! "$has_offline"; then gradle+=(--offline); fi
  if ! "$has_repository_script"; then gradle+=(--init-script scripts/gradle-verified-repository.init.gradle.kts); fi
fi

resolve_all
diff -u "$graphs" "$work/graphs.sha256"
if [[ -z $repository || ! -e $repository ]]; then
  "${tool[@]}" verify-cache "$metadata" "$signatures" "$GRADLE_USER_HOME/caches/modules-2/files-2.1"
fi

cp -- "$metadata" "gradle/strict.xml"
seed false
"${gradle[@]}" --offline --write-verification-metadata sha256 help
"${tool[@]}" check "gradle/strict.xml" "$metadata" "$supplement" "$signatures" "$keyring"
if [[ $mode == update ]]; then
  cp -- "gradle/strict.xml" "$root/$metadata"
  cp -- "$signatures" "$graphs" "$root/gradle/"
  for lock in {,ghidra-bridge/}{buildscript-gradle,gradle}.lockfile; do
    cp -- "$lock" "$root/$lock"
  done
fi
