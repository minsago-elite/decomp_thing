# Pre-screen identity register

The register binds the published development and toolchain identities and the
authenticated unranked Debian enumeration for [#2160](https://github.com/minsago-elite/decomp_thing/issues/2160).
The profile pins the code, input and registration revisions separately. It also
pins the metadata blobs and SHA-256 values, ledger size and hash, frame
membership digest and coverage checks.

From the repository root, use Python 3.12 and Git with the pinned commits already
present. Set `LEDGER` to the authorized immutable ledger supplied for the
verification. The Git reader uses the superproject object database in bare mode.
An initialized submodule and network access are unnecessary. Store outputs and
logs under ignored `build/`.

```sh
mkdir -p build/tmp build/cache
export TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1
run=$(mktemp -d build/identity-register.XXXXXX)
unshare -Urn -- python3 -B -m oracle.call_pairs.identity_register build "$LEDGER" "$run/first.json"
unshare -Urn -- python3 -B -m oracle.call_pairs.identity_register verify "$LEDGER" "$run/first.json"
unshare -Urn -- python3 -B -m oracle.call_pairs.identity_register build "$LEDGER" "$run/second.json"
unshare -Urn -- python3 -B -m oracle.call_pairs.identity_register verify "$LEDGER" "$run/second.json"
cmp "$run/first.json" "$run/second.json"
sha256sum "$run/first.json" "$run/second.json"
python3 -B -m unittest discover -s tests/oracle -p 'test_call_pair_identity_register.py' -v
```

`build` creates a new canonical UTF-8 JSON file with a final LF and refuses an
existing pathname. `verify` reconstructs the full register from the same pinned
inputs and compares every byte. The register keeps all 5,980 framed provisional
entry identities and their languages. The full ledger hash binds the 31,672
source exclusions and their metadata. Both commands print the register hash.

Published decisions, profiles, locks and manifests supply metadata claims. Git
tree entries supply opaque object IDs, modes and stored blob sizes where only
references are in scope. The gitlink records its declared URL and child commit.
Its child tree remains unresolved. The historical review supplies the separate
historical capture commitments, including the build image.

Known development or toolchain identities, dependency observations and
source-name leads retain distinct roles. Structural verification leaves
readiness withheld, with prior exposure and completeness gaps recorded. The
register grants no commitment, witness, rights or eligibility authority.
