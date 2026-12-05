#!/usr/bin/env bash
# Noble's GNU Make 4.3 opens its output-sync files in /tmp even with TMPDIR set.
# Extract just the pinned Trixie executable (glibc >= 2.38) for the observed test shards.
set -euo pipefail
cd "$(dirname "$0")/.."
case "$(uname -m)" in
  x86_64) arch=amd64; digest=70a9709e665383b06068ccd423d62ea191b65355f318a25565dbf324b254cec6 ;;
  aarch64) arch=arm64; digest=043219839669c431def9bb410c4a827f115ee5bf377469d55c4ed905f81f73be ;;
  *) echo 'Unsupported architecture for CI GNU Make' >&2; exit 1 ;;
esac

mkdir -p .gradle/ci-make/bin
scratch=$(mktemp -d .gradle/ci-make/download.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
curl --fail --location --silent --show-error --retry 2 --max-time 60 \
  "https://deb.debian.org/debian/pool/main/m/make-dfsg/make_4.4.1-2_${arch}.deb" -o "$scratch/make.deb"
printf '%s  %s\n' "$digest" "$scratch/make.deb" | sha256sum --check --strict
ar p "$scratch/make.deb" data.tar.xz | tar -xJO ./usr/bin/make > "$scratch/make"
chmod 755 "$scratch/make"
"$scratch/make" --version
mv -f -- "$scratch/make" .gradle/ci-make/bin/make
