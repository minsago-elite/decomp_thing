#!/usr/bin/env bash
set -euo pipefail

fixtures=benchmarks/call-pairs/development/historical-packets
pin=133a15a111dc29eb883fb951f25592336517b293c6ecfe14064df9b4cdd8ca59
output=${1:?pass a fresh output directory below build/}
case "$output" in
    build/?*) ;;
    *) printf '%s\n' 'use an output directory below build/' >&2; exit 2 ;;
esac
case "$output/" in
    */../*|*/./*|*//*) printf '%s\n' 'use a normalized output path' >&2; exit 2 ;;
esac

mkdir -p build/tmp build/cache
export LC_ALL=C TMPDIR="$PWD/build/tmp" XDG_CACHE_HOME="$PWD/build/cache"
export PYTHONDONTWRITEBYTECODE=1
tool=(python3 -B -m oracle.call_pairs.historical_packets)
source_args=(--source "$fixtures/source.json" --source-sha256 "$pin")

"${tool[@]}" demo "${source_args[@]}" --hidden "$fixtures/hidden.json" --output "$output/base"
"${tool[@]}" verify "${source_args[@]}" --output "$output/base"
"${tool[@]}" demo "${source_args[@]}" --hidden "$fixtures/hidden.json" --permute-hidden --output "$output/permuted"
"${tool[@]}" verify "${source_args[@]}" --output "$output/permuted"

for name in packets routing audit concordance; do
    cmp "$output/base/$name.json" "$output/permuted/$name.json"
done
if cmp -s "$output/base/hidden.json" "$output/permuted/hidden.json"; then
    printf '%s\n' 'hidden permutation did not change the control records' >&2
    exit 1
fi

python3 -B - "$output" <<'PY'
import json
import shutil
import sys
from pathlib import Path

from oracle.call_pairs.historical_packets.common import encode

output = Path(sys.argv[1])
original = output / "base"
routing = json.loads((original / "routing.json").read_bytes())
crosswalk = routing["crosswalk"]["a"]
split = next(key for key, row in crosswalk.items() if row["case"] == "split")
withheld = next(key for key, row in crosswalk.items() if row["state"] == "withheld")

for name in ("changed-domain", "dropped-fragment", "incorrect-target", "invented-withheld", "stale-decoder"):
    destination = output / name
    shutil.copytree(original, destination)
    path = destination / ("audit.json" if name == "stale-decoder" else "packets.json")
    document = json.loads(path.read_bytes())
    if name == "stale-decoder":
        document["identities"]["decoder"]["sha256"] = "0" * 64
    else:
        table = document["reviewers"]["a"]
        if name == "changed-domain":
            table[split]["scopeSha256"] = "0" * 64
        elif name == "dropped-fragment":
            table[split]["fragments"].pop()
        elif name == "incorrect-target":
            table[split]["target"] += 1
        elif name == "invented-withheld":
            table[withheld] = {**table[split], "formId": withheld}
    path.write_bytes(encode(document))
PY

for name in changed-domain dropped-fragment incorrect-target invented-withheld stale-decoder; do
    code=0
    "${tool[@]}" verify "${source_args[@]}" --output "$output/$name" > "$output/$name.log" 2>&1 || code=$?
    test "$code" -eq 1
    case "$name" in
        invented-withheld) grep -Fx 'authored packet check failed: public membership mismatch' "$output/$name.log" ;;
        stale-decoder) grep -Fx 'authored packet check failed: stale or altered audit report' "$output/$name.log" ;;
        *) grep -Fx 'authored packet check failed: packet differs from independent source projection' "$output/$name.log" ;;
    esac
done

cd "$output"
sha256sum base/*.json permuted/*.json ./*.log
