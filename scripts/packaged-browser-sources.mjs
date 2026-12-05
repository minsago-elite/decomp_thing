import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { dirname, join } from 'node:path';
import { nativeDownloadByClick } from './packaged-browser-native-download.mjs';

const sha256 = (value) => createHash('sha256').update(value).digest('hex');
// Deliberately pinned to GeneratedCMakeReconstructionProfile, like the legacy fixture. A profile change must
// update this packaged fixture instead of silently weakening manifest validation.
const PROFILE = { id: 'generated-c-make-v1', sha256: 'a448a139a09f28ad9f2e08bfcebcb9d85765a0a557ebb11db6d7634bc145f28f' };
const ROLES = {
  build: ['archive-payload', 'build-definition', 'build-input', 'editable', 'viewable'],
  header: ['archive-payload', 'build-input', 'editable', 'public-interface', 'viewable'],
  module: ['archive-payload', 'build-input', 'editable', 'module-implementation', 'viewable'],
  evidence: ['archive-payload', 'evidence', 'viewable'],
};
const role = (path) => path === 'Makefile' ? 'build' : path.startsWith('include/') ? 'header'
  : path.startsWith('src/modules/') ? 'module' : 'evidence';

const CRC = Array.from({ length: 256 }, (_, n) => {
  let value = n;
  for (let bit = 0; bit < 8; bit++) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  return value >>> 0;
});
function crc32(bytes) {
  let value = 0xffffffff;
  for (const byte of bytes) value = CRC[(value ^ byte) & 0xff] ^ (value >>> 8);
  return (value ^ 0xffffffff) >>> 0;
}
/** One stored entry: a well-formed ZIP whose payload is not this tree, so the real verifier must refuse it. */
function storedZip(name, content) {
  const fileName = Buffer.from(name); const data = Buffer.from(content); const crc = crc32(data);
  const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(fileName.length, 26);
  const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6);
  central.writeUInt32LE(crc, 16); central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(fileName.length, 28);
  const centralOffset = local.length + fileName.length + data.length;
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(1, 8); end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + fileName.length, 12); end.writeUInt32LE(centralOffset, 16);
  return Buffer.concat([local, fileName, data, central, fileName, end]);
}

/** A single line over the server's 256 KiB text line ceiling, so the reader selects its named hex fallback. */
const wide = Buffer.from(`int wide(void) { return 0; } /* ${'w'.repeat(300 * 1024)} */\n`);
/** Invalid UTF-8 followed by NUL and ELF magic bytes: binary content inside a declared text family. */
const binary = Buffer.from([0x69, 0x6e, 0x74, 0x20, 0xff, 0x0a, 0x00, 0x7f, 0x45, 0x4c, 0x46, 0x02]);
/** The attempt build log: an attempt artifact read through the log capability, never a source-tree manifest entry. */
const buildLog = 'cc -std=c11 -Iinclude -c src/modules/core.c\npackaged-sources-build-log-line\n';

const core = (changed) => Array.from({ length: 245 }, (_, index) => {
  if (index === 1) return '/* </pre><script>globalThis.__sourceExecuted = true</script> <img src=x onerror="globalThis.__sourceExecuted = true"> */';
  if (index === 4) return 'int core(void) { return DECOMP_VALUE; }';
  if (index === 19) return changed ? 'int changed_line(void) { return 2; }' : 'int original_line(void) { return 1; }';
  // A zero-width space and a tab: displayed as a U+ marker and a tab, copied as the original characters.
  if (index === 25) return 'int zero_width\u200b_name = 1;\t/* tab */';
  return `/* line ${index + 1} */`;
}).join('\n') + '\n';

/** Two retained candidates of one job with real descriptors and digests; written before server ownership. */
export async function seedSources(root) {
  await fs.mkdir(root, { mode: 0o700 });
  const jobId = 'e'.repeat(32);
  const directory = join(root, jobId);
  await fs.mkdir(directory, { mode: 0o700 });
  const input = Buffer.alloc(64);
  input.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  input.writeUInt16LE(2, 16); input.writeUInt16LE(62, 18); input.writeUInt32LE(1, 20); input.writeUInt16LE(64, 52);
  const at = new Date(Date.now() - 300_000).toISOString();
  const job = { id: jobId, filename: 'synthetic-sources.elf', status: 'uploaded', created_at: at, updated_at: at,
    size_bytes: 64, binary_path: join(directory, 'input.elf'), metadata: { format: 'ELF64', endianness: 'little',
      elf_version: 1, os_abi: 'System V', object_type: 'executable', machine: 'x86-64', entry_point: 0,
      elf_header_size: 64, program_header_count: 0, section_header_count: 0, section_name_table_index: 0 } };
  const jobBytes = JSON.stringify(job);
  // Offset 65,536 falls inside é. The valid next range starts one byte earlier on line 3.
  const header = '#pragma once\n#define DECOMP_VALUE 1\n/* '.padEnd(65535, 'x') + 'é */\n#define DECOMP_END 1\n';
  const trees = {
    run_source_a: {
      'Makefile': 'all:\n\tcc -Iinclude -o program src/modules/core.c src/modules/old.c\n# control: \0 end\n',
      'include/decomp_types.h': header,
      'src/modules/core.c': core(false),
      'src/modules/old.c': 'int old(void) { return 0; }\n',
      'src/modules/bytes.c': binary,
      'src/modules/wide.c': wide,
      'reports/confidence.json': '{"score":0.5,"note":"<img src=x onerror=alert(1)>"}\n',
      'UNRESOLVED.md': '# Unresolved\n\n- fn_2000: [details](javascript:globalThis.__sourceExecuted=true)\n',
    },
    run_source_b: {
      'Makefile': 'all:\n\tcc -Iinclude -o program src/modules/core.c src/modules/fresh.c\n# control: \0 end\n',
      'include/decomp_types.h': header,
      'src/modules/core.c': core(true),
      'src/modules/fresh.c': 'int fresh(void) { return 3; }\n',
      'src/modules/bytes.c': binary,
      'src/modules/wide.c': wide,
      'reports/confidence.json': '{"score":0.75,"note":"<img src=x onerror=alert(1)>"}\n',
      'UNRESOLVED.md': '# Unresolved\n\n- fn_2000: [details](javascript:globalThis.__sourceExecuted=true)\n',
    },
  };
  const candidates = {};
  for (const [runId, files] of Object.entries(trees)) {
    const tree = join(directory, 'reports', 'runs', runId, 'source-tree');
    const paths = Object.keys(files).sort();
    const records = paths.map((path) => {
      const bytes = Buffer.from(files[path]);
      return { path, bytes, sha256: sha256(bytes) };
    });
    for (const record of records) {
      await fs.mkdir(dirname(join(tree, record.path)), { recursive: true, mode: 0o700 });
      await fs.writeFile(join(tree, record.path), record.bytes, { flag: 'wx', mode: 0o600 });
    }
    const inputs = records.filter((record) => ROLES[role(record.path)].includes('build-input'));
    const sourceSha256 = sha256(inputs.map((record) => `${record.path.length}:${record.path}:${record.bytes.length}:${record.sha256}\n`).join(''));
    const manifest = { schemaVersion: 3, profileId: PROFILE.id, profileSha256: PROFILE.sha256, inputSha256: sha256(input),
      files: records.map((record) => ({ path: record.path, sha256: record.sha256, generator: 'packaged-browser-fixture', promptSha256: null,
        acceptedImplementation: role(record.path) === 'module' ? false : null, contentKind: 'utf8-text', roles: ROLES[role(record.path)],
        entityIds: role(record.path) === 'module' ? [`fn_${record.path.split('/').pop().split('.')[0]}`] : [] })),
      unresolvedEntityIds: [], unresolvedImplementationIds: [] };
    await fs.writeFile(join(tree, 'source_tree_manifest.json'), JSON.stringify(manifest), { flag: 'wx', mode: 0o600 });
    const contract = { schemaVersion: 3, sourceRevisionSha256: sourceSha256,
      sourceInputs: inputs.map((record) => ({ path: record.path, bytes: record.bytes.length, sha256: record.sha256 })) };
    await fs.mkdir(join(tree, 'reports'), { recursive: true, mode: 0o700 });
    await fs.writeFile(join(tree, 'reports', 'build_contract.json'), JSON.stringify(contract), { flag: 'wx', mode: 0o600 });
    candidates[runId] = { revisionId: runId.replace('run_', 'revision_'), sourceSha256 };
  }
  const attempts = Object.keys(trees).map((runId, index) => {
    const time = new Date(Date.parse(at) + index * 2000).toISOString();
    return { runId, jobId, workflow: 'reconstruct', state: 'completed', version: `version_${runId}`,
      createdAt: time, startedAt: time, endedAt: new Date(Date.parse(time) + 1000).toISOString(),
      previousRunId: index ? 'run_source_a' : null, inputRevisionId: null, harnessCapabilityId: null,
      limits: { wallClockMs: '60000', idleMs: '15000', maxOutputBytes: '1048576', maxToolCalls: '16' },
      terminalReason: 'COMPLETED', usage: null, candidate: candidates[runId], acceptedRevision: null };
  });
  // The web service requires a canonical stored workflow version once attempts exist.
  const state = { schemaVersion: 1, jobId, version: `version_${'5'.repeat(32)}`,
    legacy: { originalJobSha256: sha256(jobBytes), status: 'uploaded', recoveredInterrupted: false },
    attempts, acceptedRevision: null };
  for (const [name, bytes] of Object.entries({ 'input.elf': input, 'job.json': jobBytes, 'workflow-state.json': JSON.stringify(state) })) {
    await fs.writeFile(join(directory, name), bytes, { flag: 'wx', mode: 0o600 });
  }
  await fs.writeFile(join(directory, 'reports', 'runs', 'run_source_b', 'source-tree', 'reports', 'build.log'), buildLog, { flag: 'wx', mode: 0o600 });
  // An incomplete archive for the head attempt: present, digest-identified, and never verifiable.
  const archive = storedZip('Makefile', trees.run_source_b.Makefile);
  await fs.writeFile(join(directory, 'reports', 'runs', 'run_source_b', 'source-tree.zip'), archive, { flag: 'wx', mode: 0o600 });
  return { jobId, directory, trees, candidates, archive, archiveSha256: sha256(archive), buildLog };
}

/** Independent expected unified diff for src/modules/core.c between the two seeded trees. */
function expectedCorePatch(trees) {
  const before = trees.run_source_a['src/modules/core.c'].split('\n');
  const after = trees.run_source_b['src/modules/core.c'].split('\n');
  const lines = ['--- a/src/modules/core.c\t', '+++ b/src/modules/core.c\t', '@@ -17,7 +17,7 @@'];
  for (let index = 16; index < 23; index++) {
    if (before[index] === after[index]) lines.push(` ${before[index]}`);
    else lines.push(`-${before[index]}`, `+${after[index]}`);
  }
  return Buffer.from(lines.join('\n') + '\n');
}

async function press(cdp, tab, key = 'Enter') {
  const codes = { Enter: [13, '\r'], Tab: [9, undefined] };
  const [code, text] = codes[key];
  await cdp.call('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: code, ...(text ? { text } : {}) }, tab.sessionId);
  await cdp.call('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: code }, tab.sessionId);
}

/** Focus a control by its accessible text, then activate it with the real keyboard. */
async function activate(cdp, ready, tab, selector, text) {
  await ready(tab, `(() => {
    const element = [...document.querySelectorAll(${JSON.stringify(selector)})].find(node =>
      (node.getAttribute('aria-label') ?? node.textContent).trim() === ${JSON.stringify(text)} && !node.disabled);
    if (!element) return false;
    element.focus(); return document.activeElement === element;
  })()`, `keyboard target ${text}`);
  await press(cdp, tab);
}

export async function qualifySources({ fixture, makeTarget, cdp, evaluate, ready, waitFor, browserOrigin, manifest }) {
  const tab = await makeTarget();
  const workers = { attached: [], detached: [] };
  cdp.on('Target.attachedToTarget', (event) => {
    if (event.targetInfo.type === 'worker') workers.attached.push({ sessionId: event.sessionId, url: event.targetInfo.url, waiting: event.waitingForDebugger });
  }, tab.sessionId);
  cdp.on('Target.detachedFromTarget', (event) => { workers.detached.push(event.sessionId); }, tab.sessionId);
  await cdp.call('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, tab.sessionId);
  const job = `/nested/jobs/${fixture.jobId}`;
  const downloads = join(fixture.directory, '..', '..', 'source downloads');
  const content = `document.querySelector('[aria-label="Source range content"]').textContent`;
  const text = (value) => `document.body.innerText.includes(${JSON.stringify(value)})`;
  const head = `${job}/runs/run_source_b/revisions/revision_source_b`;
  const listing = `[...document.querySelectorAll('ul[aria-label="Recorded source inputs"] > li > a')].map(link => link.textContent)`;
  await cdp.call('Page.navigate', { url: `${browserOrigin}${head}/sources/root` }, tab.sessionId);
  await ready(tab, `(${listing}).length === 5`, 'packaged source root directory');
  assert.deepEqual(await evaluate(tab, listing), ['include', 'reports', 'src', 'Makefile', 'UNRESOLVED.md']);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Empty physical directories are not recorded in this input inventory.')`));
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Manifest entry, size not recorded')`));
  // Real keyboard navigation through opaque directory links; focus lands on the new directory heading.
  await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', 'src');
  // The shell moves focus to the page heading after route changes, so keyboard users start at the new directory.
  await ready(tab, `document.querySelector('main h2')?.textContent === 'src' && ['H1', 'H2'].includes(document.activeElement?.tagName)`, 'keyboard directory navigation');
  await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', 'modules');
  await ready(tab, `(${listing}).join() === 'bytes.c,core.c,fresh.c,wide.c'`, 'nested module directory');
  await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', 'core.c');
  await ready(tab, `!!document.querySelector('h2 bdi') && document.querySelector('h2 bdi').textContent === 'src/modules/core.c'`, 'file metadata view');
  const fileUrl = await evaluate(tab, 'location.pathname');
  assert.match(fileUrl, /\/source-files\/file_\d+_[a-f0-9]{64}$/);
  // The complete authorized download is the byte-preserving path; previews and copies are bounded ranges.
  const headCore = Buffer.from(fixture.trees.run_source_b['src/modules/core.c']);
  const coreHref = await evaluate(tab, `[...document.querySelectorAll('a[download]')].find(a => a.textContent === 'Download complete recorded input').getAttribute('href')`);
  const coreHeaders = await evaluate(tab, `fetch(${JSON.stringify(coreHref)}).then(async r => ({ status: r.status, type: r.headers.get('content-type'),
    disposition: r.headers.get('content-disposition'), nosniff: r.headers.get('x-content-type-options'), cache: r.headers.get('cache-control'),
    csp: r.headers.get('content-security-policy'),
    verification: r.headers.get('x-decomp-content-verification'), sha256: r.headers.get('x-decomp-content-sha256'),
    source: r.headers.get('x-decomp-source-sha256'), bytes: (await r.arrayBuffer()).byteLength }))`);
  assert.deepEqual({ ...coreHeaders, disposition: /^attachment;/.test(coreHeaders.disposition), cache: /no-store/.test(coreHeaders.cache) },
    { status: 200, type: 'application/octet-stream', disposition: true, nosniff: 'nosniff', cache: true, verification: 'committed-digest',
      csp: "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      sha256: sha256(headCore), source: fixture.candidates.run_source_b.sourceSha256, bytes: headCore.length });
  const coreDownload = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download complete recorded input',
    expected: headCore, expectedFilename: 'core.c', activation: 'keyboard' });
  await activate(cdp, ready, tab, 'button', 'Open source preview');
  await ready(tab, `!!document.querySelector('[role="region"][aria-label="Source range content"]')`, 'bounded preview');
  assert.equal(await evaluate(tab, 'globalThis.__sourceExecuted === true'), false, 'Markup in source must stay inert text');
  assert.ok(await evaluate(tab, `document.querySelector('[aria-label="Source range content"]').textContent.includes('<script>globalThis.__sourceExecuted')`));
  assert.equal(await evaluate(tab, `document.querySelectorAll('.source-preview script, .source-preview img').length`), 0);
  // A keyboard-activated line link names the exact revision line and keeps focus inside the viewer.
  await activate(cdp, ready, tab, 'a.source-position', 'Open revision line 20 at byte ' + Buffer.byteLength(fixture.trees.run_source_b['src/modules/core.c'].split('\n').slice(0, 19).join('\n') + '\n'));
  await ready(tab, `location.search.endsWith('&line=20') && document.activeElement?.id === 'source-preview-title'`, 'keyboard line link');
  const lineUrl = await evaluate(tab, 'location.pathname + location.search');
  await cdp.call('Page.reload', {}, tab.sessionId);
  await ready(tab, `!!document.querySelector('[aria-label="Source range content"]') && document.querySelector('.source-row a')?.textContent === '20'`, 'reloaded exact line link');
  assert.equal(await evaluate(tab, 'location.pathname + location.search'), lineUrl);

  // Local highlighting uses the bundled worker asset and that worker exits after its single answer.
  await activate(cdp, ready, tab, 'button', 'Highlight displayed rows locally');
  await ready(tab, `document.body.innerText.includes('Local colors applied.') && document.querySelectorAll('.source-token-keyword').length > 0`, 'local highlighting');
  await waitFor(() => workers.attached.length === 1 && workers.detached.includes(workers.attached[0].sessionId), 'highlight worker exit');
  const workerAsset = manifest.files.find((entry) => /^assets\/highlight\.worker-[A-Za-z0-9_-]+\.js$/.test(entry.path));
  assert.ok(workerAsset, 'The package must contain the highlight worker asset');
  assert.equal(workers.attached[0].url, `${browserOrigin}/nested/assets/ui/${workerAsset.path}`);
  assert.equal(await evaluate(tab, 'globalThis.__sourceExecuted === true'), false);
  // Leaving the viewer while a worker is still pending terminates it.
  await cdp.call('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, tab.sessionId);
  await activate(cdp, ready, tab, 'button', 'Refresh this byte range');
  await ready(tab, `[...document.querySelectorAll('button')].some(b => b.textContent === 'Highlight displayed rows locally' && !b.disabled)`, 'refreshed range');
  await activate(cdp, ready, tab, 'button', 'Highlight displayed rows locally');
  await waitFor(() => workers.attached.length === 2 && workers.attached[1].waiting, 'paused second highlight worker');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('Formatting displayed rows locally')`));
  await activate(cdp, ready, tab, 'a', 'Return to source directory');
  await ready(tab, `(${listing}).join() === 'bytes.c,core.c,fresh.c,wide.c'`, 'left the viewer');
  await waitFor(() => workers.detached.includes(workers.attached[1].sessionId), 'worker termination after leaving the viewer');
  await cdp.call('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, tab.sessionId);

  // Invalid UTF-8 stays inspectable through the named hexadecimal fallback.
  await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', 'bytes.c');
  await activate(cdp, ready, tab, 'button', 'Open source preview');
  await ready(tab, text('This input is not valid UTF-8. Hexadecimal byte values preserve the original data.'), 'hex fallback');
  assert.ok(await evaluate(tab, `${content}.includes('69 6e 74 20 ff 0a 00 7f 45 4c 46 02')`));
  assert.ok(await evaluate(tab, text('This range contains the complete file.')));
  const copyButton = `[...document.querySelectorAll('button')].some(b => b.textContent === 'Copy displayed text range')`;
  assert.equal(await evaluate(tab, copyButton), false, 'A hex fallback must not offer a text copy');
  const binaryDownload = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download complete recorded input',
    expected: fixture.trees.run_source_b['src/modules/bytes.c'], expectedFilename: 'bytes.c' });
  // A line over the 256 KiB text ceiling selects the named hex fallback, read in bounded ranges, never as text.
  const wide = fixture.trees.run_source_b['src/modules/wide.c'];
  await activate(cdp, ready, tab, 'a', 'Return to source directory');
  await ready(tab, `(${listing}).join() === 'bytes.c,core.c,fresh.c,wide.c'`, 'directory before the long line');
  await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', 'wide.c');
  await activate(cdp, ready, tab, 'button', 'Open source preview');
  await ready(tab, text('This input contains a line over the text display limit. Hexadecimal byte values are shown.'), 'long-line fallback');
  assert.ok(await evaluate(tab, text(`Loaded 65536 bytes starting at byte 0, from a ${wide.length}-byte file.`)));
  assert.ok(await evaluate(tab, text('This is a partial file range. Other bytes are not displayed or copied.')));
  assert.ok(await evaluate(tab, text('Showing rows 1–200 of 4096 in this loaded range.')));
  assert.ok(await evaluate(tab, `${content}.startsWith('0' + ${JSON.stringify(wide.subarray(0, 16).toString('hex').match(/../g).join(' '))})`));
  assert.equal(await evaluate(tab, copyButton), false, 'A long-line fallback must not offer a text copy');
  await activate(cdp, ready, tab, 'button', 'Next byte range');
  await ready(tab, `location.search === '?sourceSha256=${fixture.candidates.run_source_b.sourceSha256}&metadataVersion=' + new URLSearchParams(location.search).get('metadataVersion') + '&byte=65536'
    && ${text(`Loaded 65536 bytes starting at byte 65536, from a ${wide.length}-byte file.`)}`, 'next long-line range');
  const wideDownload = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download complete recorded input',
    expected: wide, expectedFilename: 'wide.c' });
  // The build definition and shared header are previewed as plain committed text.
  let nulTextDownload;
  for (const [name, directory] of [['Makefile', null], ['include/decomp_types.h', 'include']]) {
    await cdp.call('Page.navigate', { url: `${browserOrigin}${head}/sources/root` }, tab.sessionId);
    await ready(tab, `(${listing}).length === 5`, `root for ${name}`);
    if (directory) {
      await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', directory);
      await ready(tab, `(${listing}).join() === ${JSON.stringify(name.split('/').pop())}`, `${directory} directory`);
    }
    await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', name.split('/').pop());
    await activate(cdp, ready, tab, 'button', 'Open source preview');
    const expectedRange = directory ? 'This is a partial file range. Other bytes are not displayed or copied.' : 'This range contains the complete file.';
    await ready(tab, `!!document.querySelector('[aria-label="Source range content"]') && ${text(expectedRange)}`, `${name} preview`);
    assert.ok(await evaluate(tab, `${content}.includes(${JSON.stringify(fixture.trees.run_source_b[name].split('\n')[1].replace('\t', ''))})`));
    if (name === 'Makefile') {
      assert.ok(await evaluate(tab, `${content}.includes('# control: ⟦U+0000⟧ end')`), 'Valid UTF-8 with NUL shows its control marker');
      nulTextDownload = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download complete recorded input',
        expected: Buffer.from(fixture.trees.run_source_b[name]), expectedFilename: name });
    }
  }
  const header = Buffer.from(fixture.trees.run_source_b['include/decomp_types.h']);
  assert.ok(await evaluate(tab, text(`Loaded 65535 bytes starting at byte 0, from a ${header.length}-byte file.`)));
  await activate(cdp, ready, tab, 'button', 'Next byte range');
  await ready(tab, text(`Loaded ${header.length - 65535} bytes starting at byte 65535, from a ${header.length}-byte file.`), 'UTF-8 continuation');
  assert.equal(await evaluate(tab, "new URLSearchParams(location.search).get('byte')"), '65535');
  const renderedRows = `[...document.querySelectorAll('.source-row')].map(row => [row.querySelector('a').textContent, row.querySelector('pre').textContent])`;
  assert.deepEqual(await evaluate(tab, renderedRows), [['3 (continued)', 'é */'], ['4', '#define DECOMP_END 1']]);
  await cdp.call('Browser.grantPermissions', { origin: browserOrigin, permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] });
  await cdp.call('Page.bringToFront', {}, tab.sessionId);
  const clipboard = async (expression) => {
    const result = await cdp.call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true }, tab.sessionId);
    assert.equal(result.exceptionDetails, undefined, `Clipboard access failed: ${result.exceptionDetails?.exception?.description}`);
    return result.result.value;
  };
  await clipboard("navigator.clipboard.writeText('continuation-sentinel')");
  await activate(cdp, ready, tab, 'button', 'Copy displayed text range');
  await ready(tab, text('Copied only the displayed text range. Use the complete download to preserve original bytes.'), 'continued header copy');
  const continuedText = await clipboard('navigator.clipboard.readText()');
  assert.equal(continuedText, header.subarray(65535).toString('utf8'));
  const headerDownload = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download complete recorded input',
    expected: header, expectedFilename: 'decomp_types.h' });

  // JSON reports and Markdown notes are manifest-only entries: reachable, digest-bound, plain text.
  for (const [name, highlight] of [['reports/confidence.json', true], ['UNRESOLVED.md', false]]) {
    await cdp.call('Page.navigate', { url: `${browserOrigin}${head}/sources/root` }, tab.sessionId);
    await ready(tab, `(${listing}).length === 5`, 'root for manifest entries');
    if (name.startsWith('reports/')) {
      await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', 'reports');
      await ready(tab, `(${listing}).join() === 'confidence.json'`, 'reports directory');
    }
    await activate(cdp, ready, tab, 'ul[aria-label="Recorded source inputs"] a', name.split('/').pop());
    await ready(tab, `document.body.innerText.includes('Size not recorded') && document.body.innerText.includes('Recorded manifest entry')`, `${name} metadata`);
    await activate(cdp, ready, tab, 'button', 'Open source preview');
    await ready(tab, `!!document.querySelector('[aria-label="Source range content"]')`, `${name} preview`);
    assert.ok(await evaluate(tab, `document.querySelector('[aria-label="Source range content"]').textContent.includes(${JSON.stringify(fixture.trees.run_source_b[name].split('\n')[0])})`));
    assert.equal(await evaluate(tab, `[...document.querySelectorAll('button')].find(b => b.textContent === 'Highlight displayed rows locally').disabled`), !highlight);
    assert.equal(await evaluate(tab, `document.querySelectorAll('.source-preview a[href^="javascript"], .source-preview img').length`), 0);
  }

  // Compare with the recorded parent attempt from the source browser.
  await cdp.call('Page.navigate', { url: `${browserOrigin}${head}/sources/root` }, tab.sessionId);
  await ready(tab, `(${listing}).length === 5`, 'root before comparison');
  await activate(cdp, ready, tab, 'a', 'Compare with another revision');
  await ready(tab, `document.querySelector('main select')?.value === 'run_source_a/revision_source_a'`, 'parent revision suggestion');
  await activate(cdp, ready, tab, 'button', 'Compare revisions');
  const entries = `[...document.querySelectorAll('ul.source-diff-entries > li')].map(entry => entry.dataset.diffStatus + ':' + entry.querySelector('bdi:last-of-type').textContent)`;
  await ready(tab, `(${entries}).length === 5`, 'changed file list');
  assert.deepEqual(await evaluate(tab, entries), ['modified:Makefile', 'modified:reports/confidence.json', 'modified:src/modules/core.c',
    'added:src/modules/fresh.c', 'removed:src/modules/old.c']);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('5 changed files: 1 added, 1 removed, 3 modified, 0 renamed. 4 unchanged files are not listed.')`));
  assert.equal(await evaluate(tab, 'location.search'), '?baseRunId=run_source_a&baseRevisionId=revision_source_a');
  await activate(cdp, ready, tab, 'a', 'Compare src/modules/core.c');
  await ready(tab, `document.querySelectorAll('.source-diff-row').length > 0`, 'file hunks');
  assert.deepEqual(await evaluate(tab, `[...document.querySelectorAll('.source-diff-removed pre, .source-diff-added pre')].map(row => row.textContent.trim())`),
    ['removed int original_line(void) { return 1; }', 'added int changed_line(void) { return 2; }']);
  assert.ok(await evaluate(tab, `document.body.innerText.includes('16 unchanged lines omitted.') && document.body.innerText.includes('222 unchanged lines omitted at the end of the file.')`));
  const patchHref = await evaluate(tab, `[...document.querySelectorAll('a[download]')].find(a => a.textContent === 'Download the complete unified diff').getAttribute('href')`);
  const patch = await evaluate(tab, `fetch(${JSON.stringify(patchHref)}, { headers: { Accept: 'application/octet-stream' } }).then(async r => ({ status: r.status, type: r.headers.get('content-type'), disposition: r.headers.get('content-disposition'), text: await r.text() }))`);
  assert.equal(patch.status, 200);
  assert.equal(patch.type, 'application/octet-stream');
  assert.match(patch.disposition, /^attachment;/);
  assert.equal(patch.text, expectedCorePatch(fixture.trees).toString(), 'Direct HTTP attachment body differs from the fixture patch');
  const patchAttachment = { cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download the complete unified diff',
    expected: expectedCorePatch(fixture.trees), expectedFilename: 'core.c.diff' };
  const patchDownload = await nativeDownloadByClick(patchAttachment);
  const keyboardPatchDownload = await nativeDownloadByClick({ ...patchAttachment, activation: 'keyboard' });
  await cdp.call('Emulation.setDeviceMetricsOverride', { width: 320, height: 900, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
  assert.ok(await evaluate(tab, `document.documentElement.scrollWidth <= document.documentElement.clientWidth`), 'File comparison must fit 320 px');
  await cdp.call('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false }, tab.sessionId);
  // The base side opens the exact historical file, pinned to the compared commitments.
  await activate(cdp, ready, tab, 'a', 'Open the base file');
  await ready(tab, `!!document.querySelector('h2 bdi') && document.querySelector('h2 bdi').textContent === 'src/modules/core.c'`, 'historical base file');
  assert.match(await evaluate(tab, 'location.pathname + location.search'), new RegExp(`/runs/run_source_a/revisions/revision_source_a/source-files/file_\\d+_[a-f0-9]{64}\\?sourceSha256=${fixture.candidates.run_source_a.sourceSha256}&metadataVersion=[a-f0-9]{64}$`));
  const baseCore = Buffer.from(fixture.trees.run_source_a['src/modules/core.c']);
  assert.notDeepEqual(baseCore, headCore);
  const historicalDownload = await nativeDownloadByClick({ cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download complete recorded input',
    expected: baseCore, expectedFilename: 'core.c', activation: 'keyboard' });
  await activate(cdp, ready, tab, 'button', 'Open source preview');
  await ready(tab, `!!document.querySelector('[aria-label="Source range content"]')`, 'historical preview');
  assert.ok(await evaluate(tab, `${content}.includes('original_line')`));
  // Keep the fixture's line terminators when slicing the expected clipboard bytes.
  const historicalLines = fixture.trees.run_source_a['src/modules/core.c'].match(/[^\n]*\n/g);
  assert.equal(historicalLines.length, 245);
  const lineOffset = Buffer.byteLength(historicalLines.slice(0, 19).join(''));
  const firstPage = historicalLines.slice(19, 219).join('');
  const secondPage = historicalLines.slice(219).join('');
  await activate(cdp, ready, tab, 'a.source-position', `Open revision line 20 at byte ${lineOffset}`);
  await ready(tab, `location.search.endsWith('&byte=${lineOffset}&line=20') && document.activeElement?.id === 'source-preview-title'`, 'historical line link');
  const historicalRange = await evaluate(tab, 'location.pathname + location.search');
  assert.match(historicalRange, new RegExp(`/runs/run_source_a/revisions/revision_source_a/source-files/file_\\d+_[a-f0-9]{64}\\?sourceSha256=${fixture.candidates.run_source_a.sourceSha256}&metadataVersion=[a-f0-9]{64}&byte=${lineOffset}&line=20$`));
  await cdp.call('Page.reload', {}, tab.sessionId);
  await ready(tab, `document.querySelector('.source-row a')?.textContent === '20' && [...document.querySelectorAll('button')].some(b => b.textContent === 'Copy displayed text range')`, 'reloaded historical range');
  assert.equal(await evaluate(tab, 'location.pathname + location.search'), historicalRange);
  assert.ok(firstPage.includes('\u200b') && firstPage.includes('\t') && !firstPage.includes('changed_line'));
  assert.ok(await evaluate(tab, `${content}.includes('zero_width⟦U+200B⟧_name') && !${content}.includes('\u200b')`), 'Invisible characters must be marked in the display');
  assert.ok(await evaluate(tab, text('This is a partial file range. Other bytes are not displayed or copied.')));
  // A sentinel first, so an unchanged clipboard cannot pass for a copy.
  await clipboard(`navigator.clipboard.writeText('packaged-clipboard-sentinel').then(() => navigator.clipboard.readText())`);
  assert.equal(await clipboard('navigator.clipboard.readText()'), 'packaged-clipboard-sentinel');
  async function checkClipboardPage(expected, offset, firstLine, count) {
    const start = firstLine - 19;
    const announcement = `Showing rows ${start}–${start + count - 1} of 226 in this loaded range.`;
    await ready(tab, `[...document.querySelectorAll('.source-preview [role="status"]')].some(node => node.textContent === ${JSON.stringify(announcement)})`, 'historical row window');
    const expectedRows = historicalLines.slice(firstLine - 1, firstLine - 1 + count).map((line, index) => [
      String(firstLine + index), line.slice(0, -1).replaceAll('\u200b', '⟦U+200B⟧'),
    ]);
    assert.deepEqual(await evaluate(tab, renderedRows), expectedRows);
    assert.ok(await evaluate(tab, text(`Copy includes only the displayed rows: ${Buffer.byteLength(expected)} original UTF-8 bytes starting at byte ${offset}. U+ markers and line numbers are excluded.`)));
    assert.equal(await evaluate(tab, 'document.activeElement.textContent'), 'Copy displayed text range');
    await press(cdp, tab);
    await ready(tab, text('Copied only the displayed text range. Use the complete download to preserve original bytes.'), 'clipboard copy');
    assert.equal(await evaluate(tab, 'document.activeElement.textContent'), 'Copy displayed text range', 'Copy must retain keyboard focus through clipboard settlement');
    const copied = await clipboard('navigator.clipboard.readText()');
    assert.equal(copied, expected, `Clipboard differs from the historical rows starting at line ${firstLine}`);
    return { offset, bytes: Buffer.byteLength(copied), firstLine, rows: count };
  }
  await evaluate(tab, "document.querySelector('.source-row:last-child a').focus()");
  await press(cdp, tab, 'Tab');
  assert.equal(await evaluate(tab, 'document.activeElement.textContent'), 'Next rows', 'Tab skips Previous rows on the first page');
  await press(cdp, tab, 'Tab');
  const firstCopy = await checkClipboardPage(firstPage, lineOffset, 20, 200);
  await activate(cdp, ready, tab, 'button', 'Next rows');
  await ready(tab, "document.activeElement.textContent === 'Next rows' && document.activeElement.getAttribute('aria-disabled') === 'true'", 'focus at the last row page');
  await press(cdp, tab, 'Tab');
  const nextCopy = await checkClipboardPage(secondPage, lineOffset + firstCopy.bytes, 220, 26);
  assert.equal(await evaluate(tab, 'location.pathname + location.search'), historicalRange);
  assert.ok(tab.requests.every((request) => ['GET', 'HEAD'].includes(request.method)), 'Source browsing must not mutate');

  // The archive panel identifies the archive before download and only an explicit operation can label it.
  await cdp.call('Page.navigate', { url: `${browserOrigin}${head}/sources/root` }, tab.sessionId);
  await ready(tab, `(${listing}).length === 5`, 'root before archive status');
  assert.ok(await evaluate(tab, `document.body.innerText.includes('It is not the application JAR that runs this workbench.')`));
  assert.equal(tab.requests.filter((request) => request.url.endsWith('/source-archive')).length, 0, 'Archive status must wait for an explicit action');
  await activate(cdp, ready, tab, 'button', 'Show source archive status');
  await ready(tab, `document.querySelector('[data-archive-state]')?.dataset.archiveState === 'not-verified'`, 'unverified archive status');
  assert.ok(await evaluate(tab, `document.querySelector('[aria-label="Source archive identity"]').textContent.includes(${JSON.stringify(fixture.archiveSha256)})`));
  assert.ok(await evaluate(tab, `[...document.querySelectorAll('a[download]')].some(a => a.textContent === 'Download the source archive (ZIP, not verified)')`));
  const archiveAttachment = { cdp, tab, evaluate, waitFor, directory: downloads, text: 'Download the source archive (ZIP, not verified)',
    expected: fixture.archive, expectedFilename: 'source-tree.zip' };
  const archiveDownload = await nativeDownloadByClick(archiveAttachment);
  const keyboardArchiveDownload = await nativeDownloadByClick({ ...archiveAttachment, activation: 'keyboard' });
  assert.equal(archiveDownload.sha256, fixture.archiveSha256, 'Saved archive digest differs from the fixture archive');
  assert.equal(await evaluate(tab, `document.querySelector('[data-archive-state]')?.dataset.archiveState`), 'not-verified');
  await activate(cdp, ready, tab, 'button', 'Verify archive integrity');
  await ready(tab, `document.querySelector('[data-archive-state]')?.dataset.archiveState === 'failed'`, 'refused archive verification', 40_000);
  assert.ok(await evaluate(tab, `document.activeElement?.dataset.archiveState === 'failed'`), 'Focus must move to the new verification result');
  assert.equal(await evaluate(tab, `[...document.querySelectorAll('a[download]')].some(a => a.textContent.startsWith('Download the verified'))`), false);
  // Build logs are attempt artifacts: absent from the source manifest listing (reports/ held only
  // confidence.json above) and read through the attempt's separately documented log capability.
  await cdp.call('Page.navigate', { url: `${browserOrigin}${job}/runs/run_source_b` }, tab.sessionId);
  await ready(tab, `[...document.querySelectorAll('a')].some(a => a.textContent === 'Build log')`, 'attempt views');
  await activate(cdp, ready, tab, 'a', 'Build log');
  await ready(tab, `location.pathname.endsWith('/runs/run_source_b/logs') && [...document.querySelectorAll('.log-row')].some(row => row.textContent.includes('packaged-sources-build-log-line'))`, 'attempt build log');
  const logContent = await evaluate(tab, `fetch('/nested/api/v1/jobs/${fixture.jobId}/runs/run_source_b/logs/build/content').then(async r => ({ status: r.status,
    type: r.headers.get('content-type'), disposition: r.headers.get('content-disposition'), text: await r.text() }))`);
  assert.equal(logContent.status, 200);
  assert.match(logContent.type, /^text\/plain/);
  assert.match(logContent.disposition, /^attachment;/);
  for (const line of fixture.buildLog.trimEnd().split('\n')) assert.ok(logContent.text.includes(line), 'Build log download lost a recorded line');
  const mutations = tab.requests.filter((request) => !['GET', 'HEAD'].includes(request.method));
  assert.deepEqual(mutations.map((request) => [request.method, new URL(request.url).pathname]),
    [['POST', `/nested/api/v1/jobs/${fixture.jobId}/runs/run_source_b/revisions/revision_source_b/archive-verifications`]]);
  assert.deepEqual(tab.exceptions, []);
  return { directoryKeyboardNavigation: true, opaqueLinks: true, manifestOnlyEntries: ['reports/confidence.json', 'UNRESOLVED.md'],
    // Every family the shipped generated-C profiles serve, each opened here; logs use the attempt log capability.
    families: { cImplementation: 'src/modules/core.c', cHeader: 'include/decomp_types.h', buildDefinition: 'Makefile',
      jsonReport: 'reports/confidence.json', markdownNote: 'UNRESOLVED.md', buildLog: 'attempt-log-capability' },
    emptyDirectoriesExplained: true, markupInert: true, lineLinkReload: true, hexFallback: 'invalid-utf8',
    fallbacks: { validUtf8WithNul: { visibleMarker: true, download: nulTextDownload }, invalidUtf8Binary: { completeRange: true, textCopyOffered: false, download: binaryDownload },
      lineTooLong: { boundedRangeBytes: 65536, nextRange: true, textCopyOffered: false, download: wideDownload } },
    completeDownload: { headers: 'committed-digest', download: coreDownload, historicalDownload },
    utf8Continuation: { offset: 65535, firstLine: 3, copiedBytes: Buffer.byteLength(continuedText), completeDownload: headerDownload },
    clipboard: { historicalRange: true, bytes: firstCopy.bytes, offset: lineOffset, pages: [firstCopy, nextCopy], exactOriginalText: true, markersExcluded: true },
    buildLog: { route: 'attempt-logs', rows: true, contentAttachment: true, absentFromSourceManifest: true },
    workerAsset: workerAsset.path, workerExitedAfterAnswer: true, workerTerminatedOnLeave: true,
    diff: { statuses: 5, parentSuggested: true, patchHttpAttachment: true, patchDownload: true, nativePatchDownload: patchDownload, keyboardPatchDownload, narrowViewport: 320, historicalBase: true },
    archive: { explicitStatusRead: true, digestShown: true, archiveDownload, keyboardArchiveDownload, verification: 'failed', verifiedLabelWithheld: true }, mutationRequests: 1 };
}
