import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { nativeDownloadByClick } from './packaged-browser-native-download.mjs';
import { seedSources } from './packaged-browser-sources.mjs';

export const artifactHeapBytes = 64 * 1024 * 1024;

export async function seedArtifacts(root, python, fileHash) {
  const { jobId, directory } = await seedSources(root);
  const runId = 'run_source_a';
  const file = join(directory, 'reports', 'runs', runId, 'source-tree.zip');
  execFileSync(python, [fileURLToPath(new URL('./packaged-browser-artifact-fixture.py', import.meta.url)), file]);
  const truth = { bytes: (await fs.stat(file)).size, sha256: await fileHash(file) };
  assert.ok(truth.bytes > 2 * artifactHeapBytes);
  return { jobId, runId, file, truth };
}

async function descriptorCount(pid, file) {
  const directory = `/proc/${pid}/fd`;
  const links = await Promise.all((await fs.readdir(directory)).map(async fd => {
    try { return await fs.readlink(join(directory, fd)); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }));
  return links.filter(link => link === file).length;
}

export async function qualifyArtifacts({ fixture, pid, heapBytes, origin, tab, cdp, evaluate, ready, waitFor, directory, cookie }) {
  const { jobId, runId, truth, file } = fixture;
  assert.equal(heapBytes, artifactHeapBytes, 'Effective packaged JVM heap cap');
  const job = `${origin}/nested/api/v1/jobs/${jobId}`;
  const page = `${origin}/nested/jobs/${jobId}/runs/${runId}/evidence?artifacts=run`;
  await cdp.call('Page.navigate', { url: page }, tab.sessionId);
  const link = 'document.querySelector(\'a[download="source-tree.zip"]\')';
  await ready(tab, `${link}?.closest('li')?.innerText.includes('${truth.sha256}')`, 'catalog entry with fixture digest');
  const href = await evaluate(tab, `${link}.href`);
  const binding = new URL(href);
  assert.equal(binding.origin, origin);
  assert.ok(href.startsWith(job + '/artifacts/archive_') && href.endsWith('_' + truth.sha256 + '/content'));
  const request = (url, options = {}) => fetch(url, { redirect: 'error', ...options, headers: {
    Accept: 'application/octet-stream', Cookie: cookie, ...options.headers }, signal: options.signal ?? AbortSignal.timeout(15_000) });
  const head = await request(href, { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(head.headers.get('content-length'), String(truth.bytes));
  assert.equal(head.headers.get('content-type'), 'application/octet-stream');
  assert.equal(head.headers.get('content-disposition'), 'attachment; filename="source-tree.zip"; filename*=UTF-8\'\'source-tree.zip');
  assert.equal(head.headers.get('x-content-type-options'), 'nosniff');
  assert.match(head.headers.get('content-security-policy'), /(?:^|; )sandbox;/);
  assert.equal(head.headers.get('etag'), `"${truth.sha256}"`);
  assert.equal(head.headers.get('x-decomp-content-sha256'), truth.sha256);

  // Hold both per-session slots with real, back-pressured clients. Abort only after
  // a positive body read, live descriptors and a refused third request prove contention.
  const controllers = [];
  const prefixes = [];
  let openDescriptors;
  try {
    for (let i = 0; i < 2; i++) {
      const controller = new AbortController();
      controllers.push(controller);
      const response = await request(href, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(30_000)]) });
      assert.equal(response.status, 200);
      const { value } = await response.body.getReader().read();
      assert.ok(value.length > 0 && value.length < truth.bytes);
      prefixes.push(value.length);
    }
    openDescriptors = await descriptorCount(pid, file);
    assert.ok(openDescriptors >= 2);
    const limited = await request(href, { method: 'HEAD' });
    assert.equal(limited.status, 429);
    const runs = await request(job + '/runs', { headers: { Accept: 'application/json' } });
    assert.equal(runs.status, 200);
    assert.ok((await runs.json()).data.items.some(item => item.runId === runId));
  } finally {
    for (const controller of controllers) controller.abort();
  }
  await waitFor(async () => await descriptorCount(pid, file) === 0, 'release of both aborted file descriptors', 10_000);
  const saved = await nativeDownloadByClick({ tab, cdp, evaluate, waitFor, directory: join(directory, 'download'),
    text: 'Download source-tree.zip', expectedFilename: 'source-tree.zip', expectedDigest: truth, timeout: 60_000 });
  await waitFor(async () => await descriptorCount(pid, file) === 0, 'completed file descriptor release');
  return { heapBytes, fixture: truth, partialBytes: prefixes, descriptorsWhileHeld: openDescriptors, descriptorsAfterAbort: 0,
    concurrentAdmissionStatus: 429, workflowHistoryWhileHeld: true, headStatus: head.status, etag: head.headers.get('etag'), saved };
}
