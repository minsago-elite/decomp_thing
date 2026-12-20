# Debian call-pair development toolchain

This Linux x86-64 environment implements the toolchain lock in
[#2142](https://github.com/minsago-elite/decomp_thing/issues/2142) for the authored
controls in [#2136](https://github.com/minsago-elite/decomp_thing/issues/2136).
The driver probes identify the toolchain before any measured compiler control.

## Trust and package inputs

[profile.json](profile.json) pins Debian trixie 13.8 at
`20261121T093758Z`, including the exact InRelease and
`main/binary-amd64/Packages.xz` byte counts and SHA-256 digests. These are the
registered identities in the [corpus decision](../../../../docs/decisions/call-pair-corpus-v1.md).
The lock uses the binary index only.

The three ASCII-armored public keys come from the Debian FTP team and have
pinned byte counts and SHA-256 digests. The primary fingerprints are published
by the [Debian FTP team](https://ftp-master.debian.org/keys.html). The trixie
archive identity is also in the [key announcement](https://lists.debian.org/debian-devel-announce/2025/04/msg00001.html).
The signing fingerprints below are the exact set required by the release
policy. GnuPG verifies the signature and its primary-key binding.

| Key | Primary fingerprint | Signing fingerprint |
| --- | --- | --- |
| `archive-key-12.asc` | `B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8` | `4CB50190207B4758A3F73A796ED0E7B82643E131` |
| `archive-key-13.asc` | `04B54C3CDCA79751B16BC6B5225629DF75B188BD` | `B8E5F13176D2A7A75220028078DBA3BC47EF2265` |
| `release-13.asc` | `41587F7DB8C774BCCF131416762F67A0B2C39DE4` | `41587F7DB8C774BCCF131416762F67A0B2C39DE4` |

The verifier checks the key bytes before dearmoring them into a fresh local
keyring for `gpgv`. It requires all three signature records, compares their
signing and primary fingerprints, and reads the binary-index checksum from the
verified plaintext. Keep the original clear-signed InRelease, original ASCII
keys, exact compressed index and packages in the acquisition directory. The
verification log includes GnuPG's machine-readable status. Acquisition uses a
bounded retry followed by the same import on the archive fallback where
available. The index also has a SHA-256 by-hash fallback. Every accepted
download must match its exact commitment.

[packages.lock.json](packages.lock.json) records 60 packages and 136,037,300
compressed bytes, rooted at GCC and G++ 14, Clang 19 and GNU binutils. Replay
regenerates these rows from the verified index and requires equality. Each
row binds the binary package, architecture, revision, source and source
revision, origin, pool path, size, SHA-256, and dependency expressions.
`Depends` and `Pre-Depends` form the closed install set. Every signed clause
in this particular closure names a concrete package. The input policy pins
`linux-libc-dev` to `6.12.117-1`, the newer of its two signed architecture-all
rows. Debian version comparisons apply to each dependency. See
[Debian Policy §5.6.12](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version).

## Reproduce from a clean checkout

Use Python 3.11 or later, GnuPG (`gpg` and `gpgv`), curl with HTTPS, libarchive
`bsdtar` with ar, tar and xz support, GNU `readelf` from binutils, bubblewrap,
util-linux `unshare`, GNU diffutils, and coreutils. The host must support
unprivileged nested user and network namespaces for the commands below.
Allow about 1.4 GiB for the cache
and two unpacked roots. The commands use Bash and run from the repository root.

```sh
set -eu
mkdir -p build/call-pair-toolchain build/tmp build/cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1
state=build/call-pair-toolchain

python3 -B -m oracle.call_pairs.toolchain acquire "$state/inputs" \
  > "$state/acquisition.log" 2>&1
unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain verify "$state/inputs" \
  > "$state/offline-inputs.log" 2>&1
unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain replay \
  "$state/inputs" "$state/root-a" "$state/observed-a.json" \
  > "$state/replay-a.log" 2>&1
unshare -Urn -- python3 -B -m oracle.call_pairs.toolchain replay \
  "$state/inputs" "$state/root-b" "$state/observed-b.json" \
  > "$state/replay-b.log" 2>&1
cmp "$state/observed-a.json" "$state/observed-b.json"
cmp "$state/observed-a.json" benchmarks/call-pairs/development/toolchain/observed.lock.json
diff -qr --no-dereference "$state/root-a" "$state/root-b"
sha256sum "$state"/observed-*.json

python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_toolchain.py' -v
python3 -B scripts/check-generic-leakage.py --json
git diff --check 22733cafcf563bec93ad347a1f2793a07da3c49a
git diff --check
```

Use new root and report names on a rerun. Each replay verifies all archive
bytes before extraction and checks each archive's binary control identity.
Any acquisition, verification, construction or observation failure leaves
that environment unavailable. A failed construction is retained under its
original name. The fixture tests exercise the verifier boundary using
authored status and metadata records. A registered-input replay uses real
GnuPG and runs wholly in the offline namespace shown above.

The unpacker uses verified package data only. It supplies the merged-`/usr`
aliases `/bin`, `/sbin`, `/lib` and `/lib64` and creates empty mountpoints.
The root contains Debian libc, Linux and C++ headers, the compilers and their
runtime closure from the binary index. Bubblewrap gives each probe a read-only
root, private `/proc`, `/dev` and `/tmp`, and a cleared environment with
`PATH=/usr/bin`, `LC_ALL=C`, `TZ=UTC`, `HOME=/nonexistent` and `TMPDIR=/tmp`.
The host kernel, CPU, namespace implementation, and listed verification
tools are base inputs. The guest uses the Debian ELF interpreter and its
packaged libraries. No host filesystem subtree is mounted into the probes.

[observed.lock.json](observed.lock.json) records canonical file paths,
package owners, sizes and hashes observed after unpacking. Each independently
constructed root must match it. The observations cover driver and child-tool
identity, tool version banners, compiler search paths, include directories,
startup objects and link inputs, and dynamic-loader resolution for the
drivers, compiler children, GNU assembler, BFD linker and GNU strip. Runtime
resolution records package-owned files and omits virtual kernel mappings
and address randomization. The driver traces are dry runs at both registered
optimization levels. An empty-input preprocessing probe reports header
lookup. GCC's `collect2 --version` probe confirms BFD selection without a link.

## Invoke the profiles in the later control runner

Use a root from a successful replay and bind only a dedicated, checkout-local
control directory at `/work`. For later use under #2136, the Bash function
below takes the verified root, the control directory, a profile name from
`profile.json`, an optimization level, and the runner's guest-path arguments.
Use `gcc-c`, `gcc-cxx`, `clang-c`, or `clang-cxx`. Pass inputs and outputs using
`/work/...` guest paths. Keep the registered selection and flags intact when
adding capture options.

```sh
run_profile() {
  python3 -B - "$@" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

from oracle.call_pairs.toolchain.environment import sandbox

root, work, profile, optimization, *arguments = sys.argv[1:]
data = Path("benchmarks/call-pairs/development/toolchain/profile.json")
pin = json.loads(data.read_text())
if optimization not in pin["optimizations"]:
    raise SystemExit("unregistered optimization")
command = [*pin["drivers"][profile], *pin["common_flags"], optimization, *arguments]
subprocess.run([*sandbox(Path(root).resolve()), "--bind", str(Path(work).resolve()),
                "/work", "--chdir", "/work", "--", *command], check=True)
PY
}
```

Both GCC language drivers use `-B/usr/bin/ -fuse-ld=bfd`. Both Clang language
drivers use `-fno-integrated-as`, the locked GCC installation, and an absolute
BFD linker path. Use `/usr/bin/x86_64-linux-gnu-strip` inside the same sandbox
for the later strip step. Compilation, linking, stripping and capture
interpretation belong to the authored control run.
