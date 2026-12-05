#!/usr/bin/env bash
# Production entry point exercised on committed report pairs; no oracle credentials required.
set -euo pipefail
cd "$(dirname "$0")/.."
fixture=oracle/fixtures/full-tree-baseline-regression
evidence=build/full-tree-baseline-regression-fixtures
install -d -m 0700 "$evidence" "$evidence/scratch" "$evidence/tmp"
test -d build/install/llm_bin_patch/lib
java_bin="${JAVA_HOME:+$JAVA_HOME/bin/}java"

run_case() {
    local name="$1" expected="$2" detail="$3" rc=0
    "$java_bin" -XX:-UsePerfData -Djava.io.tmpdir="$PWD/$evidence/tmp" \
        -cp 'build/install/llm_bin_patch/lib/*' \
        decompengine.oracle.fulltree.FullTreeBaselineRegressionCli \
        "$fixture/$name.json" "$evidence/scratch" \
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
run_case pass PASSED 'no unexplained regression'
run_case regression FAILED 'mismatch identity'
run_case disappeared FAILED 'shard disappeared'
run_case swapped FAILED 'mismatch identity'
run_case excluded FAILED 'excluded population drifted'
run_case denominator FAILED 'denominator drifted'
run_case allowed PASSED 'no unexplained regression'
run_case allowed-regression FAILED 'baseline regressed'
test -z "$(ls -A "$evidence/scratch")"
