#!/usr/bin/env bash
# Exercise the production locks against a changed listing of genuinely signed
# releases. Usage: scripts/test-gradle-locked-resolution.sh VERIFIED_REPOSITORY
set -euo pipefail
cd "$(dirname "$0")/.."
repository=$(realpath "${1:?expected the verified repository path}")
tool=(python3 -I -B scripts/gradle-verification-metadata.py)
metadata=gradle/verification-metadata.xml
signatures=gradle/verification-signatures.tsv
"${tool[@]}" validate-repository "$metadata" "$signatures" "$repository"

mkdir -p build
work=$(mktemp -d "$PWD/build/gradle-lock-control.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export DECOMP_GRADLE_VERIFIED_REPOSITORY="$work/repository"
export DECOMP_GRADLE_RESOLUTION_REPORT="$work/report"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$work/home}"
cp -a --reflink=auto "$repository" "$DECOMP_GRADLE_VERIFIED_REPOSITORY"
listing=org/jetbrains/kotlin/kotlin-build-tools-impl/maven-metadata.xml
python3 -I -B - "$DECOMP_GRADLE_VERIFIED_REPOSITORY/$listing" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
original = path.read_text()
assert all(original.count(f"<version>{v}</version>") == 1 for v in ("2.4.0", "2.4.21"))
path.write_text(original.replace("<version>2.4.21</version>", ""))
PY

if "${tool[@]}" validate-repository "$metadata" "$signatures" "$DECOMP_GRADLE_VERIFIED_REPOSITORY" \
    > "$work/admission.log" 2>&1; then
  echo "admitted a changed version listing" >&2
  exit 1
fi
grep -F "$listing differs" "$work/admission.log"

# Exercise the independent resolution lock even with repository admission
# bypassed for this control. The ABI configuration must still select 2.4.21.
./gradlew --no-daemon --offline --console=plain --max-workers=2 --dependency-verification=strict \
  --init-script scripts/gradle-verified-repository.init.gradle.kts \
  --init-script scripts/gradle-resolve-all.init.gradle.kts help resolveAllConfigurations
(cd "$DECOMP_GRADLE_RESOLUTION_REPORT" && sha256sum --quiet -c "$OLDPWD/gradle/resolution-graphs.sha256")
grep -Fx $'component\torg.jetbrains.kotlin:kotlin-build-tools-impl:2.4.21' \
  "$DECOMP_GRADLE_RESOLUTION_REPORT/root/kotlinAbiValidationCompatClasspath.tsv"
grep -Fx $'component\torg.jetbrains.kotlin:kotlin-build-tools-impl:2.4.0' \
  "$DECOMP_GRADLE_RESOLUTION_REPORT/root/kotlinCompilerClasspath.tsv"
