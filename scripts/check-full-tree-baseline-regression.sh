#!/usr/bin/env bash
# Production entry point compares freshly generated fixture reports against frozen checkpoints.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -ne 1 ]]; then
    echo "usage: $0 <fresh producer fixture output directory>" >&2
    exit 2
fi
fixture=oracle/fixtures/full-tree-baseline-regression
evidence=build/full-tree-baseline-regression-fixtures
install -d -m 0700 "$evidence" "$evidence/scratch" "$evidence/tmp"
test -d build/install/llm_bin_patch/lib
java_bin="${JAVA_HOME:+$JAVA_HOME/bin/}java"

# The accepted bindings are fixed in the repository. Only the current report bindings
# are derived from freshly generated files; never copy an accepted report into current.
python3 - "$fixture/producer-accepted.json" "$1" "$evidence/generated-pass-manifest.json" <<'PYTHON'
import hashlib, json, pathlib, sys
accepted_path, current_root, manifest_path = map(pathlib.Path, sys.argv[1:])
accepted = json.loads(accepted_path.read_bytes())
manifest = {"schemaVersion": 1}
for subsystem in ("function", "data", "call"):
    prior = dict(accepted[subsystem])
    prior["path"] = str((accepted_path.parent / prior["path"]).resolve(strict=True))
    current_path = (current_root / f"{subsystem}.json").resolve(strict=True)
    if current_path.samefile(prior["path"]):
        raise ValueError(f"{subsystem} current report aliases accepted checkpoint")
    current_bytes = current_path.read_bytes()
    current = {"path": str(current_path), "artifactSha256": hashlib.sha256(current_bytes).hexdigest()}
    if subsystem != "data":
        current["truthIndexSha256"] = json.loads(current_bytes)["truthIndexSha256"]
    manifest[subsystem] = {"accepted": prior, "current": current, "allowances": {}}
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
PYTHON

run_case() {
    local name="$1" expected="$2" detail="$3" manifest="${4:-$fixture/$1.json}" rc=0
    "$java_bin" -XX:-UsePerfData -Djava.io.tmpdir="$PWD/$evidence/tmp" \
        -cp 'build/install/llm_bin_patch/lib/*' \
        decompengine.oracle.fulltree.FullTreeBaselineRegressionCli \
        "$manifest" "$evidence/scratch" \
        >"$evidence/$name.json" 2>"$evidence/$name.stderr" || rc=$?
    python3 - "$evidence/$name.json" "$rc" "$expected" "$detail" <<'PY'
import json, sys
path, rc, expected, detail = sys.argv[1:]
with open(path) as f:
    report = json.load(f)
assert report['schemaVersion'] == 1, report
passed = expected == 'PASSED'
assert report['passed'] == passed, report
assert (int(rc) == 0) == passed, (rc, report)
rows = {row['subsystem']: row for row in report['comparisons']}
assert set(rows) == {'function', 'data', 'call'}, report
assert rows['function']['status'] == rows['data']['status'] == 'PASSED', report
assert rows['call']['status'] == expected, report
assert detail in rows['call']['detail'], report
print(path, rows['call']['status'], rows['call']['detail'])
PY
}
run_case generated-pass PASSED 'no unexplained regression' "$evidence/generated-pass-manifest.json"
run_case regression FAILED 'mismatch identity'
run_case disappeared FAILED 'shard disappeared'
run_case swapped FAILED 'mismatch identity'
run_case excluded FAILED 'excluded population drifted'
run_case denominator FAILED 'denominator drifted'
run_case allowed PASSED 'no unexplained regression'
run_case allowed-regression FAILED 'baseline regressed'
test -z "$(ls -A "$evidence/scratch")"
