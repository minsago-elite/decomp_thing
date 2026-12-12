#!/bin/sh
# One bounded Gradle installDist invocation for the archival image build (#2013).
# It is the single place that sets the archival resolver retry properties.
#
# Cold retry window: Gradle retries a transient repository failure, including
# HTTP 429, up to MAX_TENTATIVES requests per resource and sleeps the initial
# backoff, then 2x, 4x, ... between them, so the sleeps total
# (2^(MAX_TENTATIVES-1) - 1) x the initial backoff. Each build draws its initial
# backoff uniformly from [BACKOFF_FLOOR_MS, BACKOFF_FLOOR_MS + BACKOFF_JITTER_MS)
# so concurrent CI builds do not retry in lockstep. With 8 tentatives and
# 3000-5000 ms, one throttled resource waits 381-635 s (6.4-10.6 min) before
# Gradle reports the failure. The 45-minute timeout bounds the whole invocation.
set -eu

MAX_TENTATIVES=8
BACKOFF_FLOOR_MS=3000
BACKOFF_JITTER_MS=2000

if [ -n "${ARCHIVAL_GRADLE_INITIAL_BACKOFF_MS:-}" ]; then
  # Loopback resolver controls only; the image build never sets this.
  initial_backoff_ms=$ARCHIVAL_GRADLE_INITIAL_BACKOFF_MS
else
  random=$(od -An -N2 -tu2 /dev/urandom | tr -d ' \n')
  initial_backoff_ms=$((BACKOFF_FLOOR_MS + random % BACKOFF_JITTER_MS))
fi
case $initial_backoff_ms in
  '' | *[!0-9]*) echo "archival Gradle retry: invalid initial backoff" >&2; exit 2 ;;
esac

echo "archival Gradle retry: $MAX_TENTATIVES tentatives, initial backoff $initial_backoff_ms ms," \
  "at most $((initial_backoff_ms * ((1 << (MAX_TENTATIVES - 1)) - 1) / 1000)) s of backoff per resource"

# Optional verified repository that the archival CI job builds (#2044). It must
# match gradle/verification-metadata.xml byte for byte, including every version
# listing, so the dependency graph comes only from pinned bytes. The init script
# then makes it the only plugin and dependency repository, and strict dependency
# verification checks every artifact again as Gradle uses it. The build isn't
# --offline, because fetchGhidra downloads its hash-locked archive; no other
# repository is left for dependency resolution. Without the repository, Gradle
# resolves from the declared repositories.
unset GRADLE_RO_DEP_CACHE DECOMP_GRADLE_VERIFIED_REPOSITORY
set --
if [ -n "${ARCHIVAL_GRADLE_REPOSITORY:-}" ] && [ -f "$ARCHIVAL_GRADLE_REPOSITORY/verified-repository.sha256" ]; then
  if [ ! -s gradle/verification-metadata.xml ]; then
    echo "archival Gradle dependencies: refusing a repository without verification metadata" >&2
    exit 2
  fi
  python3 -I -B scripts/gradle-verification-metadata.py validate-repository \
    gradle/verification-metadata.xml gradle/verification-signatures.tsv "$ARCHIVAL_GRADLE_REPOSITORY"
  export DECOMP_GRADLE_VERIFIED_REPOSITORY="$ARCHIVAL_GRADLE_REPOSITORY"
  set -- --init-script scripts/gradle-verified-repository.init.gradle.kts
  echo "archival Gradle dependencies: only from the verified repository $ARCHIVAL_GRADLE_REPOSITORY"
else
  echo "archival Gradle dependencies: no verified repository; resolving from the declared repositories"
fi

exec timeout --signal=TERM --kill-after=30s 45m \
  "${ARCHIVAL_GRADLEW:-./gradlew}" --no-daemon \
  --dependency-verification=strict \
  -Dorg.gradle.internal.repository.max.tentatives="$MAX_TENTATIVES" \
  -Dorg.gradle.internal.repository.initial.backoff="$initial_backoff_ms" \
  -Dorg.gradle.internal.http.connectionTimeout=30000 \
  -Dorg.gradle.internal.http.socketTimeout=60000 \
  "$@" installDist
