import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/preact';
import axe from 'axe-core';
import { options } from 'preact';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Bootstrap, RevisionDirectory, RevisionDirectoryEntry } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { decodeResponse } from '../src/api/decode';
import { App } from '../src/app/App';
import { pluralForm } from '../src/copy/format';
import { sourceCopy } from '../src/copy/sources';
import { textMessage } from '../src/shared/messages';
import { createBrowserSession } from '../src/session/session';
import { SOURCE_TREE_INDENT_LEVELS, SOURCE_TREE_ROW_LIMIT } from '../src/sources/tree';

// Route-level controls over an in-memory, contract-validated synthetic server: no listener, network, worker or browser.
const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
const bootstrap = (JSON.parse(readFileSync(resolve(process.cwd(), '../contracts/web/v1/fixtures/bootstrap.json'), 'utf8')) as { data: Bootstrap }).data;
const jobId = 'a'.repeat(32);
const revisionPath = (revisionId: string) => `/nested/jobs/${jobId}/runs/run_1/revisions/${revisionId}`;
const sessions: ReturnType<typeof createBrowserSession>[] = [];
// Large-tree cases mount up to 500 rows in jsdom; axe over that DOM is the slowest step.
const LARGE_TREE_MS = 30000;
beforeEach(() => { transport.get.mockReset(); });
afterEach(() => { for (const session of sessions.splice(0)) session.dispose(); });

async function session(maxSourceChunkBytes = bootstrap.limits.maxSourceChunkBytes) {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', limits: { ...bootstrap.limits, maxSourceChunkBytes },
      sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  sessions.push(value);
  await value.initialize({ kind: 'absent' });
  return value;
}

async function settle() {
  for (let index = 0; index < 4; index += 1) await act(async () => { await new Promise(resolve => setTimeout(resolve, 5)); });
}

interface Recorded { directoryId: string; cursor: string | null; limit: string | null; bytes: number }
type FileFacts = Partial<Pick<Extract<RevisionDirectoryEntry, { kind: 'file' }>, 'sizeBytes' | 'declaredViewable' | 'declaredUtf8Text' | 'commitment'>>;

/**
 * Immediate-child pages over a recorded path list, following the server contract: directories first, UTF-16 label order,
 * opaque revision-bound identities, 50-row pages, root plus at most 31 trailing breadcrumbs. Every page is decoded by the
 * real contract decoder before the SPA sees it, so the fake cannot serve a shape the production client would refuse.
 * Children are indexed by parent once, so a page costs only its own entries.
 */
function syntheticServer(revisionId: string, paths: readonly string[], facts: Record<string, FileFacts> = {}, metadataVersion = 'c'.repeat(64)) {
  const sorted = [...paths].sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
  const salt = [...revisionId].reduce((sum, character) => sum * 31 + character.charCodeAt(0), 7) % 65536;
  const hex = (value: number) => (salt * 1_000_000 + value).toString(16).padStart(64, '0');
  const directories = new Map<string, string>([['', 'root']]);
  const prefixes = new Map<string, string>([['root', '']]);
  const children = new Map<string, Map<string, RevisionDirectoryEntry>>([['', new Map()]]);
  const files = new Map<string, number>([['', 0]]);
  for (const [index, path] of sorted.entries()) {
    const parts = path.split('/');
    for (let depth = 0; depth < parts.length; depth++) {
      const prefix = parts.slice(0, depth).join('/');
      files.set(prefix, (files.get(prefix) ?? 0) + 1);
      const name = parts[depth]!;
      const siblings = children.get(prefix)!;
      if (depth === parts.length - 1) {
        siblings.set(name, { kind: 'file', fileId: `file_${index}_${hex(index)}`, displayName: name, sizeBytes: '12', sha256: 'd'.repeat(64),
          declaredUtf8Text: true, declaredViewable: true, commitment: 'source-input', ...facts[path] });
        continue;
      }
      const directory = parts.slice(0, depth + 1).join('/');
      if (!directories.has(directory)) {
        const id = `dir_${directories.size}_${depth + 1}_${hex(directories.size)}`;
        directories.set(directory, id); prefixes.set(id, directory); children.set(directory, new Map());
        siblings.set(name, { kind: 'directory', directoryId: id, displayName: name, sourceFileCount: 0 });
      }
      (siblings.get(name) as Extract<RevisionDirectoryEntry, { kind: 'directory' }>).sourceFileCount++;
    }
  }
  const ordered = new Map<string, RevisionDirectoryEntry[]>();
  const orderedChildren = (prefix: string) => {
    let entries = ordered.get(prefix);
    if (!entries) {
      entries = [...children.get(prefix)!.values()].sort((left, right) => left.kind !== right.kind ? (left.kind === 'directory' ? -1 : 1)
        : left.displayName < right.displayName ? -1 : 1);
      ordered.set(prefix, entries);
    }
    return entries;
  };
  const requests: Recorded[] = [];
  function page(directoryId: string, query: URLSearchParams, version: string): RevisionDirectory {
    const prefix = prefixes.get(directoryId);
    if (prefix === undefined) throw new ApiClientError('http_error', { status: 404, serverCode: 'SOURCE_DIRECTORY_NOT_FOUND' });
    const entries = orderedChildren(prefix);
    const limit = Number(query.get('limit') ?? '50');
    const offset = query.get('cursor') === null ? 0 : Number(query.get('cursor')!.slice('page_'.length));
    const items = entries.slice(offset, offset + limit);
    const parts = prefix === '' ? [] : prefix.split('/');
    const crumbs = [{ directoryId: 'root', displayName: null as string | null }];
    for (let depth = Math.max(1, parts.length - 30); depth <= parts.length; depth++) {
      crumbs.push({ directoryId: directories.get(parts.slice(0, depth).join('/'))!, displayName: parts[depth - 1]! });
    }
    return { binding: { jobId, runId: 'run_1', revisionId }, authority: 'source-input-commitments', sourceSha256: 'b'.repeat(64), metadataVersion: version,
      directoryId, parentDirectoryId: parts.length === 0 ? null : parts.length === 1 ? 'root' : directories.get(parts.slice(0, -1).join('/'))!,
      displayName: parts.at(-1) ?? null, depth: parts.length, breadcrumbs: crumbs, omittedAncestors: Math.max(0, parts.length - 31),
      emptyDirectories: 'not-recorded', sourceFileCount: files.get(prefix)!, totalChildren: entries.length, items,
      page: { limit, snapshotVersion: version, nextCursor: offset + items.length < entries.length ? `page_${offset + items.length}` : null } };
  }
  return {
    requests, directories,
    route: (directory: string, cursor?: string) => `/jobs/${jobId}/runs/run_1/revisions/${revisionId}/source-directories/${directories.get(directory)}?limit=50${cursor ? `&cursor=${cursor}` : ''}`,
    serve(kind: string, path: string, version = metadataVersion): { data: RevisionDirectory } {
      const [route, search] = path.split('?');
      const match = new RegExp(`^/jobs/${jobId}/runs/run_1/revisions/([^/]+)/source-directories/([^/]+)$`).exec(route!);
      if (kind !== 'revisionDirectory' || !match) throw new Error(`unexpected ${kind} ${path}`);
      if (match[1] !== revisionId) throw new ApiClientError('http_error', { status: 404, serverCode: 'REVISION_NOT_FOUND' });
      const query = new URLSearchParams(search);
      const data = page(match[2]!, query, version);
      const text = JSON.stringify({ apiVersion: 1, kind: 'revisionDirectory', requestId: `request_${requests.length + 1}`, data });
      requests.push({ directoryId: match[2]!, cursor: query.get('cursor'), limit: query.get('limit'), bytes: new TextEncoder().encode(text).length });
      return { data: decodeResponse(text, 'revisionDirectory').data };
    },
  };
}

/** 49 modules × 25 units × 20 files, a 120-file directory, a 60-level Unicode/space chain and two root files: 24,623 files. */
function largeTree(): string[] {
  const paths: string[] = [];
  for (let module = 0; module < 49; module++) for (let unit = 0; unit < 25; unit++) for (let file = 0; file < 20; file++) {
    paths.push(`module é ${String(module).padStart(2, '0')}/unit ${String(unit).padStart(2, '0')}/f ${String(file).padStart(2, '0')}.c`);
  }
  for (let file = 0; file < 120; file++) paths.push(`many files/item ${String(file).padStart(3, '0')}.c`);
  paths.push([...Array.from({ length: 60 }, (_, depth) => `deep space é ${depth}`), 'leaf 😀.c'].join('/'));
  paths.push('Makefile', 'UNRESOLVED.md');
  return paths;
}

const tree = () => screen.getByRole('list', { name: sourceCopy.title });
// Attribute lookups instead of role queries: computing every accessible name of a 500-row tree per query is slow in jsdom.
function toggle(name: string, scope: ParentNode = document): HTMLButtonElement {
  const label = textMessage(sourceCopy.treeContents, { name });
  const found = [...scope.querySelectorAll<HTMLButtonElement>('button.source-tree-toggle')].filter(button => button.getAttribute('aria-label') === label);
  expect(found).toHaveLength(1);
  return found[0]!;
}
const mounted = () => tree().querySelectorAll('li').length;
const region = (name: string, scope: ParentNode = document) => document.getElementById(toggle(name, scope).getAttribute('aria-controls')!)!;
/** The tree's one persistent polite status region. */
const status = () => { const found = document.querySelectorAll('[data-source-tree-status]'); expect(found).toHaveLength(1); return found[0]!; };
const incomplete = (count: number, total: number) => textMessage(pluralForm(total - count, { one: sourceCopy.treeIncompleteOne, other: sourceCopy.treeIncomplete }),
  { count, total, remaining: total - count });
const modules = (count: number, first = 0) => Array.from({ length: count }, (_, index) => `module é ${String(first + index).padStart(2, '0')}`);
const pinned = `sourceSha256=${'b'.repeat(64)}&metadataVersion=${'c'.repeat(64)}`;

async function open(server: ReturnType<typeof syntheticServer>, path: string, maxSourceChunkBytes?: string) {
  transport.get.mockImplementation((kind, route) => Promise.resolve().then(() => server.serve(kind, route)));
  const auth = await session(maxSourceChunkBytes);
  history.replaceState(null, '', path);
  render(<App basePath="/nested" session={auth} />);
  await screen.findByRole('list', { name: sourceCopy.title }, { timeout: 10000 });
  await settle();
  return auth;
}

it('expands one directory per explicit action with a single first-page read and no recursive download', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  expect(server.requests).toEqual([expect.objectContaining({ directoryId: 'root', cursor: null, limit: '50' })]);
  expect(screen.getByText(textMessage(sourceCopy.page, { count: 50, total: 53 }))).toBeTruthy();
  expect(screen.getByText(sourceCopy.pageIncomplete)).toBeTruthy();
  expect(screen.getByText(sourceCopy.treeBoundary)).toBeTruthy();
  expect(mounted()).toBe(50);
  // The first read pins the address to its observed snapshot; every link names only opaque identities and that pin.
  expect(window.location.search).toBe(`?${pinned}`);
  const button = toggle('module é 00');
  expect(button.getAttribute('aria-expanded')).toBe('false');
  expect(button.hasAttribute('aria-controls')).toBe(false);
  fireEvent.click(button);
  expect(button.getAttribute('aria-expanded')).toBe('true');
  expect(document.getElementById(button.getAttribute('aria-controls')!)!.textContent).toContain(sourceCopy.treeLoading);
  // A-J2: one persistent polite region reports the start, then the complete outcome, of the read.
  expect(status().getAttribute('aria-live')).toBe('polite');
  expect(status().textContent).toBe(textMessage(sourceCopy.treeAnnounceLoading, { name: 'module é 00' }));
  await settle();
  expect(status().textContent).toBe(textMessage(sourceCopy.treeAnnounceComplete, { name: 'module é 00', total: 25 }));
  const moduleId = server.directories.get('module é 00')!;
  expect(server.requests.slice(1)).toEqual([expect.objectContaining({ directoryId: moduleId, cursor: null, limit: '50' })]);
  const region = document.getElementById(button.getAttribute('aria-controls')!)!;
  const units = within(region).getByRole('list', { name: textMessage(sourceCopy.treeContents, { name: 'module é 00' }) });
  expect(within(units).getAllByRole('link')).toHaveLength(25);
  for (const link of within(units).getAllByRole('link')) {
    expect(link.getAttribute('href')).toMatch(new RegExp(`^${revisionPath('revision_1')}/sources/dir_[0-9]+_2_[0-9a-f]{64}\\?${pinned}$`, 'u'));
  }
  // None of the 25 child directories (500 files) was read: expansion is one level and explicit.
  expect(server.requests).toHaveLength(2);
  fireEvent.click(within(units).getByRole('button', { name: textMessage(sourceCopy.treeContents, { name: 'unit 03' }) }));
  await settle();
  expect(server.requests).toHaveLength(3);
  expect(server.requests[2]!.directoryId).toBe(server.directories.get('module é 00/unit 03'));
  const files = within(region).getByRole('list', { name: textMessage(sourceCopy.treeContents, { name: 'unit 03' }) });
  const file = within(files).getByRole('link', { name: 'f 07.c' });
  expect(file.getAttribute('href')).toMatch(new RegExp(`^${revisionPath('revision_1')}/source-files/file_[0-9]+_[0-9a-f]{64}\\?${pinned}$`, 'u'));
  // Collapsing discards the branch and its nested branch; re-expanding is another explicit read, never a cached tree.
  fireEvent.click(button);
  expect(button.getAttribute('aria-expanded')).toBe('false');
  expect(mounted()).toBe(50);
  fireEvent.click(button);
  await settle();
  expect(server.requests).toHaveLength(4);
  expect(within(document.getElementById(button.getAttribute('aria-controls')!)!).queryByRole('list', { name: textMessage(sourceCopy.treeContents, { name: 'unit 03' }) })).toBeNull();
}, LARGE_TREE_MS);

it('keeps a 24,623-file tree within the 500-row D0 budget with one bounded request per expansion', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  const perExpansion: number[] = [];
  let limitedAt: string | null = null;
  for (let module = 0; module < 48; module++) {
    const name = `module é ${String(module).padStart(2, '0')}`;
    const before = server.requests.length;
    fireEvent.click(toggle(name));
    await settle();
    const added = server.requests.slice(before);
    expect(mounted()).toBeLessThanOrEqual(SOURCE_TREE_ROW_LIMIT);
    if (added.length === 0) { limitedAt = name; break; }
    expect(added).toHaveLength(1);
    expect(added[0]).toMatchObject({ directoryId: server.directories.get(name), cursor: null, limit: '50' });
    perExpansion.push(added[0]!.bytes);
  }
  // Each module holds 500 files, so an expansion reserves a full 50-row page and receives 25 rows:
  // 50 + 17 × 25 = 475 mounted rows; an 18th reservation would exceed 500 and is explained without a request.
  expect(perExpansion).toHaveLength(17);
  expect(limitedAt).toBe('module é 17');
  expect(mounted()).toBe(475);
  expect(Math.max(...perExpansion)).toBeLessThan(16 * 1024);
  expect(server.requests).toHaveLength(18);
  const limitedRegion = document.getElementById(toggle('module é 17').getAttribute('aria-controls')!)!;
  expect(limitedRegion.textContent).toContain(textMessage(sourceCopy.treeRowLimit, { limit: SOURCE_TREE_ROW_LIMIT }));
  // The polite region states the refusal instead of keeping module é 16's "Loaded …" message.
  expect(status().textContent).toBe(textMessage(sourceCopy.treeAnnounceLimited, { name: 'module é 17' }));
  const ownPage = within(limitedRegion).getByRole('link', { name: textMessage(sourceCopy.treeOpenDirectory, { name: 'module é 17' }) });
  expect(ownPage.getAttribute('href')).toBe(`${revisionPath('revision_1')}/sources/${server.directories.get('module é 17')}?${pinned}`);
  expect(within(limitedRegion).queryByRole('button')).toBeNull();
  // Collapsing one module frees its rows; the over-budget directory can then be read with one explicit action.
  fireEvent.click(toggle('module é 00'));
  const retry = within(limitedRegion).getByRole('button', { name: sourceCopy.treeLoadHere });
  fireEvent.click(retry);
  await settle();
  expect(server.requests).toHaveLength(19);
  expect(server.requests[18]!.directoryId).toBe(server.directories.get('module é 17'));
  expect(mounted()).toBe(475);
}, LARGE_TREE_MS);

it('pages a wide branch on explicit requests, keeps focus on Load more between pages and moves it to the first new entry at the end', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  fireEvent.click(toggle('many files'));
  await settle();
  const region = document.getElementById(toggle('many files').getAttribute('aria-controls')!)!;
  expect(region.textContent).toContain(incomplete(50, 120));
  expect(status().textContent).toBe(textMessage(sourceCopy.treeAnnouncePartial, { name: 'many files', count: 50, total: 120, remaining: 70 }));
  const manyId = server.directories.get('many files')!;
  for (const [count, cursor] of [[100, 'page_50'], [120, 'page_100']] as const) {
    const more = within(region).getByRole('button', { name: sourceCopy.treeLoadMore });
    more.focus();
    fireEvent.click(more);
    expect((more as HTMLButtonElement).disabled).toBe(true);
    await settle();
    expect(server.requests.at(-1)).toMatchObject({ directoryId: manyId, cursor, limit: '50' });
    const names = within(region).getAllByRole('link').map(link => link.textContent);
    expect(names).toHaveLength(count);
    // Order stays the server's deterministic order across pages, without duplicates.
    expect(names).toEqual([...names].sort());
    if (count < 120) {
      expect(region.textContent).toContain(incomplete(count, 120));
      expect(status().textContent).toBe(textMessage(sourceCopy.treeAnnouncePartial, { name: 'many files', count, total: 120, remaining: 120 - count }));
      expect(document.activeElement).toBe(more);
    }
  }
  expect(within(region).queryByRole('button', { name: sourceCopy.treeLoadMore })).toBeNull();
  expect(region.textContent).not.toContain('not loaded');
  expect(status().textContent).toBe(textMessage(sourceCopy.treeAnnounceComplete, { name: 'many files', total: 120 }));
  // The completing page removed the control, so focus lands on the first entry it loaded.
  expect(document.activeElement?.textContent).toBe('item 100.c');
  expect(server.requests.map(request => [request.directoryId === manyId ? 'many' : request.directoryId, request.cursor])).toEqual([
    ['root', null], ['many', null], ['many', 'page_50'], ['many', 'page_100']]);
}, LARGE_TREE_MS);

it('reloads a deep direct link to the same job, attempt, revision and directory with omitted ancestors', async () => {
  const server = syntheticServer('revision_1', largeTree());
  const auth = await open(server, `${revisionPath('revision_1')}/sources/root`);
  // Expand the Unicode/space chain 40 levels: one request per level, one row per level.
  let name = 'deep space é 0';
  for (let depth = 0; depth < 40; depth++) {
    fireEvent.click(toggle(name));
    await settle();
    name = `deep space é ${depth + 1}`;
  }
  expect(server.requests).toHaveLength(41);
  expect(mounted()).toBe(50 + 40);
  // A-J1: only the first levels indent; deeper branches state their level instead of indenting further.
  const branches = [...document.querySelectorAll<HTMLElement>('.source-tree-branch')];
  expect(branches).toHaveLength(40);
  for (const branch of branches) {
    const depth = Number(branch.dataset.depth);
    expect(branch.classList.contains('source-tree-branch-capped')).toBe(depth > SOURCE_TREE_INDENT_LEVELS);
    expect(branch.querySelector(':scope > .source-tree-depth') !== null).toBe(depth > SOURCE_TREE_INDENT_LEVELS);
  }
  expect(document.querySelector('[data-depth="40"] > .source-tree-depth')!.textContent)
    .toBe(textMessage(sourceCopy.treeDepth, { depth: 40, name: 'deep space é 39' }));
  const link = screen.getByRole('link', { name: 'deep space é 40' });
  const href = link.getAttribute('href')!;
  expect(href).not.toContain('deep');
  expect(href).not.toContain('%20');
  expect(auth).toBeTruthy();
  cleanupSessions();
  // A fresh document at the copied link reads exactly that directory of that revision.
  const fresh = syntheticServer('revision_1', largeTree());
  await open(fresh, href);
  expect(fresh.requests).toEqual([expect.objectContaining({ directoryId: server.directories.get(
    Array.from({ length: 41 }, (_, depth) => `deep space é ${depth}`).join('/')), cursor: null })]);
  expect(screen.getAllByRole('heading', { level: 2 }).map(heading => heading.textContent)).toContain('deep space é 40');
  const crumbs = screen.getByRole('navigation', { name: sourceCopy.breadcrumbs });
  expect(crumbs.textContent).toContain(textMessage(sourceCopy.omitted, { count: 10 }));
  expect(within(crumbs).getByText('deep space é 40').closest('[aria-current]')?.getAttribute('aria-current')).toBe('page');
  expect(screen.getByText(sourceCopy.emptyDirectories)).toBeTruthy();
  // From this depth-41 page, seven nested expansions reach a capped branch whose level counts from the revision root.
  for (let depth = 41; depth < 48; depth++) { fireEvent.click(toggle(`deep space é ${depth}`)); await settle(); }
  const capped = document.querySelector<HTMLElement>('.source-tree-branch-capped')!;
  expect(capped.dataset.depth).toBe(String(SOURCE_TREE_INDENT_LEVELS + 1));
  expect(capped.querySelector(':scope > .source-tree-depth')!.textContent)
    .toBe(textMessage(sourceCopy.treeDepth, { depth: 48, name: 'deep space é 47' }));
}, LARGE_TREE_MS);

it('explains files that cannot be previewed and a runtime without previews once', async () => {
  const server = syntheticServer('revision_1', ['big.bin', 'note.txt', 'opaque.o', 'ok.c', 'UNRESOLVED.md'], {
    'big.bin': { sizeBytes: '8388609', declaredUtf8Text: false },
    'opaque.o': { declaredViewable: false, declaredUtf8Text: false },
    'UNRESOLVED.md': { sizeBytes: null, commitment: 'manifest-digest' },
  });
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  const row = (file: string) => within(tree()).getByRole('link', { name: file }).closest('li')!.textContent;
  expect(row('big.bin')).toContain(sourceCopy.tooLarge);
  expect(row('big.bin')).toContain(sourceCopy.declaredBinary);
  expect(row('opaque.o')).toContain(sourceCopy.notViewable);
  expect(row('ok.c')).toContain(sourceCopy.declaredViewable);
  // A manifest entry states once that its size is not recorded.
  expect(row('UNRESOLVED.md')).toContain(sourceCopy.commitmentShort['manifest-digest']);
  expect(row('UNRESOLVED.md').toLowerCase().split('size not recorded')).toHaveLength(2);
  expect(screen.queryByText(sourceCopy.treePreviewDisabled)).toBeNull();
  expect(screen.queryByText(sourceCopy.pageIncomplete)).toBeNull();
  cleanupSessions();
  await open(syntheticServer('revision_1', ['ok.c']), `${revisionPath('revision_1')}/sources/root`, '0');
  expect(screen.getAllByText(sourceCopy.treePreviewDisabled)).toHaveLength(1);
  // Rows keep their declaration-based reason; the runtime limitation is stated once, not on every row.
  expect(within(tree()).getByRole('link', { name: 'ok.c' }).closest('li')!.textContent).toContain(sourceCopy.declaredViewable);
});

it('refuses an expansion page from a changed snapshot and keeps a retry that reads once more', async () => {
  const server = syntheticServer('revision_1', ['src/a.c', 'src/b.c', 'Makefile']);
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  transport.get.mockImplementation((kind, route) => Promise.resolve(server.serve(kind, route, 'e'.repeat(64))));
  fireEvent.click(toggle('src'));
  await settle();
  const region = document.getElementById(toggle('src').getAttribute('aria-controls')!)!;
  expect(within(region).getByRole('alert').textContent).toContain(sourceCopy.expired);
  expect(within(region).queryByRole('list')).toBeNull();
  transport.get.mockImplementation((kind, route) => Promise.resolve(server.serve(kind, route)));
  fireEvent.click(within(region).getByRole('button', { name: sourceCopy.treeRetry }));
  await settle();
  expect(within(region).getAllByRole('link').map(link => link.textContent)).toEqual(['a.c', 'b.c']);
  expect(server.requests).toHaveLength(3);
});

it('abandons a pending expansion when its directory is collapsed', async () => {
  const server = syntheticServer('revision_1', ['src/a.c', 'Makefile']);
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  let signal: AbortSignal | undefined; let release: (value: unknown) => void = () => {};
  transport.get.mockImplementation((_kind, _route, options) => { signal = options.signal; return new Promise(resolve => { release = resolve; }); });
  fireEvent.click(toggle('src'));
  await settle();
  expect(signal?.aborted).toBe(false);
  fireEvent.click(toggle('src'));
  expect(signal?.aborted).toBe(true);
  // The cancelled read leaves no "Loading contents of src…" standing in the polite status region.
  expect(status().textContent).toBe('');
  release(server.serve('revisionDirectory', `/jobs/${jobId}/runs/run_1/revisions/revision_1/source-directories/${server.directories.get('src')}?limit=50`));
  await settle();
  expect(toggle('src').getAttribute('aria-expanded')).toBe('false');
  expect(mounted()).toBe(2);
  expect(status().textContent).toBe('');
});

it.each([
  ['a directory removed in a later revision', 'revision_2', 404, 'SOURCE_DIRECTORY_NOT_FOUND', sourceCopy.removedDirectory],
  ['an unregistered revision', 'revision_9', 404, 'REVISION_NOT_FOUND', sourceCopy.revisionNotFound],
  ['a missing source snapshot', 'revision_1', 503, 'SOURCE_REVISION_UNAVAILABLE', sourceCopy.snapshotUnavailable],
] as const)('explains %s with fixed copy and a route back', async (_name, revisionId, status, serverCode, text) => {
  const earlier = syntheticServer('revision_1', ['gone/a.c', 'kept.c']);
  const later = syntheticServer('revision_2', ['kept.c']);
  const goneId = earlier.directories.get('gone')!;
  transport.get.mockImplementation((kind, route) => {
    if (serverCode === 'SOURCE_REVISION_UNAVAILABLE') return Promise.reject(new ApiClientError('http_error', { status, serverCode }));
    return Promise.resolve().then(() => (revisionId === 'revision_2' ? later : earlier).serve(kind, route));
  });
  const auth = await session();
  history.replaceState(null, '', `${revisionPath(revisionId)}/sources/${goneId}`);
  render(<App basePath="/nested" session={auth} />);
  const alert = await screen.findByRole('alert', {}, { timeout: 10000 });
  expect(alert.textContent).toContain(text);
  expect(screen.getByRole('link', { name: sourceCopy.returnAttempt }).getAttribute('href')).toBe(`/nested/jobs/${jobId}/runs/run_1`);
  if (serverCode === 'SOURCE_DIRECTORY_NOT_FOUND') {
    expect(screen.getByRole('link', { name: sourceCopy.openRoot }).getAttribute('href')).toBe(`${revisionPath('revision_2')}/sources/root`);
    for (const link of screen.getAllByRole('link', { name: sourceCopy.compareRevisions })) expect(link.getAttribute('href')).toBe(`${revisionPath('revision_2')}/source-diff`);
    // The same identity still resolves in the revision that recorded it.
    expect(() => earlier.serve('revisionDirectory', `/jobs/${jobId}/runs/run_1/revisions/revision_1/source-directories/${goneId}?limit=50`)).not.toThrow();
  } else expect(screen.queryByRole('link', { name: sourceCopy.openRoot })).toBeNull();
});

it('drops over-limit marks inside a collapsed branch, so re-expanding shows them closed (O-J1)', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  for (const name of modules(17)) { fireEvent.click(toggle(name)); await settle(); }
  expect(mounted()).toBe(475);
  const first = () => region('module é 00');
  fireEvent.click(toggle('unit 00', first()));
  await settle();
  expect(mounted()).toBe(495);
  const before = server.requests.length;
  fireEvent.click(toggle('unit 01', first()));
  await settle();
  expect(server.requests).toHaveLength(before);
  expect(region('unit 01', first()).textContent).toContain(textMessage(sourceCopy.treeRowLimit, { limit: SOURCE_TREE_ROW_LIMIT }));
  fireEvent.click(toggle('module é 00'));
  fireEvent.click(toggle('module é 00'));
  await settle();
  // Without the fix unit 01 came back expanded with the row-limit notice and no read.
  expect(toggle('unit 01', first()).getAttribute('aria-expanded')).toBe('false');
  expect(toggle('unit 01', first()).hasAttribute('aria-controls')).toBe(false);
  expect(toggle('unit 00', first()).getAttribute('aria-expanded')).toBe('false');
}, LARGE_TREE_MS);

it('refuses a continuation retry that the row budget no longer allows and offers the own page instead (A-J3)', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  fireEvent.click(toggle('many files'));
  await settle();
  transport.get.mockImplementation((kind, route) => route.includes('cursor=')
    ? Promise.reject(new ApiClientError('timeout')) : Promise.resolve().then(() => server.serve(kind, route)));
  fireEvent.click(within(region('many files')).getByRole('button', { name: sourceCopy.treeLoadMore }));
  await settle();
  expect(within(region('many files')).getByRole('alert')).toBeTruthy();
  expect(within(region('many files')).getByRole('button', { name: sourceCopy.treeRetry })).toBeTruthy();
  // Siblings then use the budget: 50 + 50 + 15 × 25 = 475 rows, so the next 50-row page no longer fits.
  for (const name of modules(15)) { fireEvent.click(toggle(name)); await settle(); }
  expect(mounted()).toBe(475);
  const failed = region('many files');
  expect(within(failed).queryByRole('button', { name: sourceCopy.treeRetry })).toBeNull();
  expect(within(failed).queryByRole('button', { name: sourceCopy.treeLoadMore })).toBeNull();
  expect(within(failed).getByRole('link', { name: textMessage(sourceCopy.treeOpenDirectory, { name: 'many files' }) })
    .getAttribute('href')).toBe(`${revisionPath('revision_1')}/sources/${server.directories.get('many files')}?${pinned}`);
}, LARGE_TREE_MS);

it('offers a failed first-page retry only while it fits, otherwise the own page (A-J3 round 2)', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  const manyId = server.directories.get('many files')!;
  transport.get.mockImplementation((kind, route) => route.includes(`/source-directories/${manyId}`)
    ? Promise.reject(new ApiClientError('timeout')) : Promise.resolve().then(() => server.serve(kind, route)));
  fireEvent.click(toggle('many files'));
  await settle();
  expect(within(region('many files')).getByRole('alert')).toBeTruthy();
  expect(within(region('many files')).getByRole('button', { name: sourceCopy.treeRetry })).toBeTruthy();
  // Siblings then use the budget: 50 + 17 × 25 = 475 rows, so the failed directory's 50-row first page no longer fits.
  for (const name of modules(17)) { fireEvent.click(toggle(name)); await settle(); }
  expect(mounted()).toBe(475);
  const before = transport.get.mock.calls.length;
  const failed = region('many files');
  // Without the fix the retry stayed, read nothing and replaced the error with the row-limit notice.
  expect(within(failed).queryByRole('button', { name: sourceCopy.treeRetry })).toBeNull();
  expect(within(failed).getByRole('alert')).toBeTruthy();
  expect(within(failed).getByRole('link', { name: textMessage(sourceCopy.treeOpenDirectory, { name: 'many files' }) })
    .getAttribute('href')).toBe(`${revisionPath('revision_1')}/sources/${manyId}?${pinned}`);
  expect(transport.get.mock.calls.length).toBe(before);
}, LARGE_TREE_MS);

it('keeps a read that settles before the next render when a sibling is expanded at once (G-J1)', async () => {
  const server = syntheticServer('revision_1', ['first/a.c', 'first/b.c', 'second/c.c', 'Makefile']);
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  const pending = new Map<string, () => void>();
  transport.get.mockImplementation((kind, route) => new Promise(resolve => { pending.set(route, () => { resolve(server.serve(kind, route)); }); }));
  const hooks = options as { debounceRendering?: ((callback: () => void) => void) | undefined };
  const debounce = hooks.debounceRendering;
  // Hold renders back so the settled read and the next click happen before the tree re-renders.
  hooks.debounceRendering = callback => { setTimeout(callback, 40); };
  try {
    fireEvent.click(toggle('first'));
    await new Promise(resolve => setTimeout(resolve, 60));
    pending.get(server.route('first'))!();
    for (let index = 0; index < 20; index++) await Promise.resolve();
    fireEvent.click(toggle('second'));
    await new Promise(resolve => setTimeout(resolve, 60));
    pending.get(server.route('second'))!();
    await new Promise(resolve => setTimeout(resolve, 120));
  } finally { hooks.debounceRendering = debounce; }
  await settle();
  // Without the fix the sibling's transition wrote back a stale copy: "first" stayed loading with no read in flight.
  expect(within(region('first')).getAllByRole('link').map(link => link.textContent)).toEqual(['a.c', 'b.c']);
  expect(region('first').textContent).not.toContain(sourceCopy.treeLoading);
  expect(within(region('second')).getAllByRole('link').map(link => link.textContent)).toEqual(['c.c']);
});

it('recovers an inline removed directory unpinned, from the revision root or a comparison (G-J3)', async () => {
  const server = syntheticServer('revision_1', ['gone/a.c', 'Makefile']);
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  expect(window.location.search).toBe(`?${pinned}`);
  transport.get.mockImplementation(() => Promise.reject(new ApiClientError('http_error', { status: 404, serverCode: 'SOURCE_DIRECTORY_NOT_FOUND' })));
  fireEvent.click(toggle('gone'));
  await settle();
  const gone = region('gone');
  expect(within(gone).getByRole('alert').textContent).toContain(sourceCopy.removedDirectory);
  // The stale pin would only reopen this page or expire; both recoveries are unpinned revision routes.
  expect(within(gone).getByRole('link', { name: sourceCopy.openRoot }).getAttribute('href')).toBe(`${revisionPath('revision_1')}/sources/root`);
  expect(within(gone).getByRole('link', { name: sourceCopy.compareRevisions }).getAttribute('href')).toBe(`${revisionPath('revision_1')}/source-diff`);
  expect(within(gone).queryByRole('button', { name: sourceCopy.treeRetry })).toBeNull();
});

it('has no automated WCAG A/AA violations with nested, incomplete and over-budget branches open', async () => {
  const server = syntheticServer('revision_1', largeTree());
  await open(server, `${revisionPath('revision_1')}/sources/root`);
  fireEvent.click(toggle('many files'));
  await settle();
  for (let module = 0; module < 18; module++) { fireEvent.click(toggle(`module é ${String(module).padStart(2, '0')}`)); await settle(); }
  fireEvent.click(toggle('deep space é 0'));
  await settle();
  expect(screen.getAllByText(textMessage(sourceCopy.treeRowLimit, { limit: SOURCE_TREE_ROW_LIMIT }), { exact: false }).length).toBeGreaterThan(0);
  expect(screen.getByText(incomplete(50, 120))).toBeTruthy();
  const result = await axe.run(document.body, {
    runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
    rules: { 'color-contrast': { enabled: false } }, resultTypes: ['violations'],
  });
  expect(result.violations.map(violation => ({ rule: violation.id, targets: violation.nodes.slice(0, 3).map(node => node.target.join(' ')) }))).toEqual([]);
}, LARGE_TREE_MS * 2);

function cleanupSessions() {
  cleanup();
  for (const session of sessions.splice(0)) session.dispose();
}
