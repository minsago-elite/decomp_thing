import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import test from 'node:test';
import { SOURCE_TREE_BUDGETS, SOURCE_TREE_MODULES, layoutChainPages, percentile, seedSourceTree, sourceTreeActionSample, sourceTreeBudgetFailures, sourceTreePaths } from './packaged-browser-source-tree.mjs';

// Pure controls for the packaged source-tree D0 measurement (#188). No browser, JVM or network is started.
const action = (overrides = {}) => ({ label: 'expand', feedbackMs: 16, dataMs: 120, longestTaskMs: 0, directoryReads: 1, limit: '50', ...overrides });
const passing = () => ({ actions: Array.from({ length: 40 }, () => action()), maximumMountedRows: 457, peakHeapBytes: 40e6, peakRowsHeapBytes: 40e6, retainedGrowthBytes: 1e6 });

test('the seeded revision stays within the 25,000-record catalogue and uses only profile templates', () => {
  const paths = sourceTreePaths();
  assert.equal(paths.length, SOURCE_TREE_MODULES * 5 + 4);
  assert.ok(paths.length <= 25_000);
  assert.deepEqual(paths.map(entry => entry.path), [...paths.map(entry => entry.path)].sort());
  assert.equal(new Set(paths.map(entry => entry.path)).size, paths.length);
  const templates = [/^Makefile$/, /^UNRESOLVED\.md$/, /^include\/decomp_types\.h$/, /^src\/main\.c$/, /^include\/modules\/module_\d{4}\.h$/,
    /^src\/modules\/module_\d{4}\.c$/, /^src\/modules\/module_\d{4}_internal\.h$/, /^reports\/modules\/module_\d{4}\.json$/, /^reports\/agent-executions\/module_\d{4}\.json$/];
  for (const { path, roles } of paths) {
    assert.ok(templates.some(template => template.test(path)), path);
    assert.deepEqual(roles, [...roles].sort(), `${path} roles are sorted`);
    assert.ok(roles.includes('archive-payload') && roles.includes('viewable'), `${path} carries the profile's implicit roles`);
  }
  // The wide directories exceed one 500-row view many times over, so paging and the row budget are exercised.
  assert.equal(paths.filter(entry => entry.path.startsWith('src/modules/')).length, SOURCE_TREE_MODULES * 2);
});

test('the seed writes one candidate whose descriptor commits exactly its build inputs', async () => {
  await mkdir(join(process.cwd(), 'build'), { recursive: true });
  const root = await mkdtemp(join(process.cwd(), 'build', 'source-tree-seed-'));
  try {
    const data = join(root, 'data');
    const fixture = await seedSourceTree(data);
    const tree = join(data, fixture.jobId, 'reports', 'runs', fixture.runId, 'source-tree');
    const manifest = JSON.parse(await readFile(join(tree, 'source_tree_manifest.json'), 'utf8'));
    const contract = JSON.parse(await readFile(join(tree, 'reports', 'build_contract.json'), 'utf8'));
    const state = JSON.parse(await readFile(join(data, fixture.jobId, 'workflow-state.json'), 'utf8'));
    assert.equal(manifest.files.length, fixture.files);
    assert.equal(contract.sourceInputs.length, manifest.files.filter(file => file.roles.includes('build-input')).length);
    assert.equal(contract.sourceRevisionSha256, fixture.sourceSha256);
    assert.deepEqual(state.attempts[0].candidate, { revisionId: fixture.revisionId, sourceSha256: fixture.sourceSha256 });
    assert.ok(Buffer.byteLength(JSON.stringify(manifest)) < 16 * 1024 * 1024, 'manifest stays under the metadata ceiling');
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('nearest-rank percentiles count every sample and never interpolate', () => {
  assert.equal(percentile([5], 0.95), 5);
  assert.equal(percentile(Array.from({ length: 20 }, (_, index) => index + 1), 0.95), 19);
  assert.equal(percentile([1, 2, 3, 100], 0.95), 100);
  assert.throws(() => percentile([], 0.95));
  assert.throws(() => percentile([1, Number.NaN], 0.95));
});

test('budget verdicts name each exceeded D0 budget and accept a passing run', () => {
  assert.deepEqual(sourceTreeBudgetFailures(passing()), []);
  const slow = passing(); slow.actions[0] = action({ feedbackMs: 400 }); slow.actions[1] = action({ feedbackMs: 400 }); slow.actions[2] = action({ feedbackMs: 400 });
  assert.match(sourceTreeBudgetFailures(slow).join('\n'), /feedback p95 400 ms exceeds 100 ms/);
  // A red data budget names whether the server's time to first byte or the page used it.
  const server = passing(); for (let index = 0; index < 3; index++) server.actions[index] = action({ dataMs: 900, serverMs: 850, pageMs: 50 });
  for (let index = 3; index < 40; index++) server.actions[index] = action({ serverMs: 100, pageMs: 20 });
  assert.match(sourceTreeBudgetFailures(server).join('\n'), /data p95 900 ms exceeds 500 ms \(server time-to-first-byte p95 850 ms, page p95 50 ms\)/);
  const unsplit = passing(); for (let index = 0; index < 3; index++) unsplit.actions[index] = action({ dataMs: 900 });
  assert.match(sourceTreeBudgetFailures(unsplit).join('\n'), /server time-to-first-byte p95 not recorded, page p95 not recorded/);
  const oneSlow = passing(); oneSlow.actions[0] = action({ dataMs: 4000 });
  assert.deepEqual(sourceTreeBudgetFailures(oneSlow), [], 'a single outlier in 40 samples is within p95');
  const tasks = passing(); for (let index = 0; index < 3; index++) tasks.actions[index] = action({ longestTaskMs: 80 });
  assert.match(sourceTreeBudgetFailures(tasks).join('\n'), /append task p95 80 ms exceeds 50 ms/);
  assert.match(sourceTreeBudgetFailures({ ...passing(), maximumMountedRows: 501 }).join('\n'), /mounted rows 501 exceed 500/);
  assert.match(sourceTreeBudgetFailures({ ...passing(), peakHeapBytes: SOURCE_TREE_BUDGETS.heapBytes + 1 }).join('\n'), /post-GC heap/);
  assert.match(sourceTreeBudgetFailures({ ...passing(), peakRowsHeapBytes: SOURCE_TREE_BUDGETS.heapBytes + 1 }).join('\n'), /post-GC heap at peak mounted rows/);
  assert.match(sourceTreeBudgetFailures({ ...passing(), peakRowsHeapBytes: undefined }).join('\n'), /post-GC heap at peak mounted rows undefined/);
  assert.match(sourceTreeBudgetFailures({ ...passing(), retainedGrowthBytes: SOURCE_TREE_BUDGETS.retainedGrowthBytes + 1 }).join('\n'), /retained heap growth/);
  const doubled = passing(); doubled.actions[4] = action({ directoryReads: 2 });
  assert.match(sourceTreeBudgetFailures(doubled).join('\n'), /2 directory reads instead of exactly one/);
  const unbounded = passing(); unbounded.actions[5] = action({ limit: '200' });
  assert.match(sourceTreeBudgetFailures(unbounded).join('\n'), /page limit 200/);
  assert.match(sourceTreeBudgetFailures({ ...passing(), actions: [action()] }).join('\n'), /at least 20 measured actions/);
});

test('fractional action timings reach the p95 verdict without rounding below a budget', () => {
  const report = passing();
  for (let index = 0; index < 3; index++) {
    report.actions[index] = sourceTreeActionSample('expand', { feedbackMs: 100, dataMs: 500, longestTaskMs: 50, longTasks: 1 }, [{ limit: '50' }], 457);
  }
  assert.deepEqual(sourceTreeBudgetFailures(report), [], 'exactly at the limits passes');
  for (let index = 0; index < 3; index++) {
    report.actions[index] = sourceTreeActionSample('expand', { feedbackMs: 100.4, dataMs: 500.4, longestTaskMs: 50.4, longTasks: 1 }, [{ limit: '50' }], 457);
  }
  const failures = sourceTreeBudgetFailures(report).join('\n');
  assert.match(failures, /feedback p95 100\.4 ms exceeds 100 ms/);
  assert.match(failures, /data p95 500\.4 ms exceeds 500 ms/);
  assert.match(failures, /append task p95 50\.4 ms exceeds 50 ms/);
});

test('the layout chain is a consistent revision-bound directory chain', () => {
  const chain = layoutChainPages({ jobId: 'd'.repeat(32), runId: 'run_1', revisionId: 'revision_layout', levels: 12 });
  assert.equal(chain.pages.size, 13);
  let parent = null; let depth = 0;
  for (const document of chain.pages.values()) {
    const page = document.data;
    assert.equal(page.depth, depth);
    assert.equal(page.parentDirectoryId, parent);
    assert.equal(page.breadcrumbs.length, depth + 1);
    assert.equal(page.breadcrumbs.at(-1).directoryId, page.directoryId);
    assert.equal(page.totalChildren, page.items.length);
    assert.equal(page.items.reduce((count, item) => count + (item.kind === 'file' ? 1 : item.sourceFileCount), 0), page.sourceFileCount);
    assert.deepEqual(page.binding, { jobId: 'd'.repeat(32), runId: 'run_1', revisionId: 'revision_layout' });
    for (const item of page.items) assert.match(item.kind === 'file' ? item.fileId : item.directoryId, /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/);
    const child = page.items.find(item => item.kind === 'directory');
    if (child) {
      const next = chain.pages.get(child.directoryId).data;
      assert.equal(next.sourceFileCount, child.sourceFileCount);
      assert.equal(next.displayName, child.displayName);
    }
    parent = page.directoryId; depth++;
  }
});
