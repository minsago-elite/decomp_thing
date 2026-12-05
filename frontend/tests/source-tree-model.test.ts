// @vitest-environment node
import { expect, it } from 'vitest';
import type { RevisionDirectory, RevisionDirectoryChild, RevisionDirectoryEntry } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { sourcePreviewNotice } from '../src/sources/navigation';
import { EMPTY_SOURCE_TREE, SOURCE_TREE_ROW_LIMIT, acceptBranchPage, canContinue, canRetry, collapseBranch, continueBranch, continuationCost, entryPrecedes,
  expandBranch, mountedRows, retryBranch, settleBranch } from '../src/sources/tree';
import type { SourceBranch, SourceTreeState } from '../src/sources/tree';

// Synthetic captured DTOs only: no DOM, transport, server or browser.
const selected = { jobId: 'a'.repeat(32), runId: 'run_1', revisionId: 'revision_1' };
const hex = (value: number) => value.toString(16).padStart(64, '0');
const file = (name: string, index: number): RevisionDirectoryEntry => ({ kind: 'file', fileId: `file_${index}_${hex(index)}`, displayName: name,
  sizeBytes: '1', sha256: hex(index), declaredUtf8Text: true, declaredViewable: true, commitment: 'source-input' });
const child = (name: string, index: number, files: number): RevisionDirectoryChild => ({ kind: 'directory', directoryId: `dir_${index}_1_${hex(index)}`,
  displayName: name, sourceFileCount: files });
const names = (count: number, offset = 0) => Array.from({ length: count }, (_, index) => file(`f${String(index + offset).padStart(3, '0')}.c`, index + offset));

function page(owner: RevisionDirectoryChild, items: RevisionDirectoryEntry[], total: number, nextCursor: string | null,
  overrides: Partial<RevisionDirectory> = {}, parentDirectoryId = 'root'): RevisionDirectory {
  return { binding: selected, authority: 'source-input-commitments', sourceSha256: 'b'.repeat(64), metadataVersion: 'c'.repeat(64),
    directoryId: owner.directoryId, parentDirectoryId, displayName: owner.displayName, depth: 1,
    breadcrumbs: [{ directoryId: 'root', displayName: null }, { directoryId: owner.directoryId, displayName: owner.displayName }],
    omittedAncestors: 0, emptyDirectories: 'not-recorded', sourceFileCount: owner.sourceFileCount, totalChildren: total, items,
    page: { limit: 50, snapshotVersion: 'c'.repeat(64), nextCursor }, ...overrides };
}

/** Expand and settle in one step, as a completed read would. */
function opened(state: SourceTreeState, owner: RevisionDirectoryChild, items: RevisionDirectoryEntry[], total: number, nextCursor: string | null,
  parentId = 'root', pageRows = 50): SourceTreeState {
  const expanded = expandBranch(state, pageRows, owner, parentId);
  expect(expanded.read).toBe(true);
  return settleBranch(expanded.state, owner.directoryId, { page: page(owner, items, total, nextCursor, {}, parentId) });
}

it('orders directories before files and each kind by UTF-16 code units, matching the server', () => {
  expect(entryPrecedes(child('z', 1, 1), file('a', 2))).toBe(true);
  expect(entryPrecedes(file('a', 2), child('z', 1, 1))).toBe(false);
  // U+FF21 (fullwidth A) sorts after an astral emoji's high surrogate U+D83D in UTF-16 order.
  expect(entryPrecedes(file('😀.c', 1), file('Ａ.c', 2))).toBe(true);
  expect(entryPrecedes(file('B', 1), file('a', 2))).toBe(true);
  expect(entryPrecedes(file('a', 1), file('a', 2))).toBe(false);
});

it('accepts consecutive pages of one expanded branch and refuses inconsistent continuations', () => {
  const owner = child('src é', 7, 120);
  const first = names(50), second = names(50, 50);
  const started = expandBranch(EMPTY_SOURCE_TREE, 50, owner, 'root').state.branches.get(owner.directoryId)!;
  expect(started).toMatchObject({ status: 'loading', reserved: 50, items: [], total: null });
  const loaded = acceptBranchPage(started, page(owner, first, 120, 'next_1'));
  expect(loaded).toMatchObject({ status: 'ready', reserved: 0, total: 120, nextCursor: 'next_1' });
  expect(continuationCost(loaded)).toBe(50);
  const continued = acceptBranchPage({ ...loaded, status: 'loading', reserved: 50 }, page(owner, second, 120, 'next_2'));
  expect(continued.items).toHaveLength(100);
  expect(continuationCost(continued)).toBe(20);
  const refused: Array<[string, SourceBranch, RevisionDirectory]> = [
    ['rewound order', loaded, page(owner, first.slice(0, 10), 120, 'next_3')],
    ['changed total', loaded, page(owner, second.map((entry, index) => ({ ...entry, displayName: `g${index}` })), 121, 'next_3')],
    ['foreign parent', started, page(owner, first, 120, 'next_1', { parentDirectoryId: `dir_9_1_${hex(9)}` })],
    ['relabelled row', started, page(owner, first, 120, 'next_1', { displayName: 'other' })],
    ['changed recorded count', started, page(owner, first, 120, 'next_1', { sourceFileCount: 121 })],
    ['other directory', started, page(owner, first, 120, 'next_1', { directoryId: `dir_8_1_${hex(8)}` })],
    // A-J4: a continuation is advertised exactly while entries remain.
    ['early end without a continuation', started, page(owner, first, 120, null)],
    ['continuation after the last entry', continued, page(owner, names(20, 100), 120, 'next_4')],
    ['first page complete but continued', started, page(child('small', 7, 3), names(3), 3, 'next_1', { directoryId: owner.directoryId, displayName: owner.displayName, sourceFileCount: 120 })],
    // A-J4: a continuation that adds nothing would never finish the branch.
    ['empty continuation', loaded, page(owner, [], 120, 'next_1')],
  ];
  for (const [name, branch, response] of refused) expect(() => acceptBranchPage(branch, response), name).toThrow(ApiClientError);
  const duplicate: RevisionDirectoryEntry = { ...(second[0] as Extract<RevisionDirectoryEntry, { kind: 'file' }>), fileId: (first[0] as { fileId: string }).fileId };
  expect(() => acceptBranchPage(loaded, page(owner, [duplicate], 120, 'next_3'))).toThrow(ApiClientError);
  // The final page completes the branch without a continuation.
  expect(acceptBranchPage(continued, page(owner, names(20, 100), 120, null))).toMatchObject({ nextCursor: null, total: 120 });
});

it('keeps mounted rows and in-flight reservations within the D0 row budget and frees collapsed descendants', () => {
  const owners = Array.from({ length: 12 }, (_, index) => child(`module ${index}`, index + 1, 1000));
  let state = EMPTY_SOURCE_TREE;
  let expanded = 0;
  for (const owner of owners) {
    const next = expandBranch(state, 50, owner, 'root');
    if (!next.read) { state = next.state; break; }
    expect(mountedRows(50, next.state)).toBeLessThanOrEqual(SOURCE_TREE_ROW_LIMIT);
    const items = Array.from({ length: 50 }, (_, index) => child(`d${String(index).padStart(2, '0')}`, 1000 + expanded * 50 + index, 20));
    state = settleBranch(next.state, owner.directoryId, { page: page(owner, items, 50, null) });
    expanded++;
  }
  // 50 page rows plus nine 50-row branches reach exactly 500; the tenth is marked open without a read.
  expect(expanded).toBe(9);
  expect(mountedRows(50, state)).toBe(SOURCE_TREE_ROW_LIMIT);
  expect([...state.limited]).toEqual([[owners[9]!.directoryId, 'root']]);
  // The refusal replaces the previous "Loaded …" announcement with its reason.
  expect(state.announcement).toEqual({ kind: 'limited', directoryId: owners[9]!.directoryId, name: 'module 9' });
  const { state: collapsed, discarded } = collapseBranch(state, owners[0]!.directoryId);
  expect(discarded).toEqual([owners[0]!.directoryId]);
  expect(mountedRows(50, collapsed)).toBe(SOURCE_TREE_ROW_LIMIT - 50);
  // A failed read releases its reservation but keeps the rows it already loaded.
  const reserved = continueBranch({ ...collapsed, branches: new Map(collapsed.branches).set(owners[1]!.directoryId,
    { ...collapsed.branches.get(owners[1]!.directoryId)!, total: 80, nextCursor: 'next_1' }) }, 50, owners[1]!.directoryId);
  expect(reserved.cursor).toBe('next_1');
  expect(mountedRows(50, reserved.state)).toBe(SOURCE_TREE_ROW_LIMIT - 50 + 30);
  const failed = settleBranch(reserved.state, owners[1]!.directoryId, { failure: new ApiClientError('timeout') }).branches.get(owners[1]!.directoryId)!;
  expect(failed).toMatchObject({ status: 'failed', reserved: 0 });
  expect(failed.items).toHaveLength(50);
});

it('discards over-limit marks inside a collapsed branch so re-expanding shows them closed (O-J1)', () => {
  // Fill the budget so a nested expansion is marked over the limit without a read.
  let state = EMPTY_SOURCE_TREE;
  const module = child('module 00', 1, 500);
  const units = Array.from({ length: 25 }, (_, index) => child(`unit ${String(index).padStart(2, '0')}`, 100 + index, 20));
  state = opened(state, module, units, 25, null);
  const fillers = Array.from({ length: 8 }, (_, index) => child(`filler ${index}`, 200 + index, 50));
  for (const [index, filler] of fillers.entries()) state = opened(state, filler, names(50, 1000 + index * 50), 50, null);
  expect(mountedRows(50, state)).toBe(50 + 25 + 400);
  state = opened(state, units[0]!, names(20, 5000), 20, null, module.directoryId);
  const over = expandBranch(state, 50, units[1]!, module.directoryId);
  expect(over.read).toBe(false);
  expect(over.state.limited.get(units[1]!.directoryId)).toBe(module.directoryId);
  const { state: collapsed, discarded } = collapseBranch(over.state, module.directoryId);
  expect(discarded.sort()).toEqual([module.directoryId, units[0]!.directoryId].sort());
  // Without the fix the nested mark survived and unit 01 reappeared expanded with the row-limit notice.
  expect(collapsed.limited.size).toBe(0);
  const reopened = opened(collapsed, module, units, 25, null);
  expect(reopened.limited.has(units[1]!.directoryId)).toBe(false);
  expect(reopened.branches.has(units[0]!.directoryId)).toBe(false);
  // Collapsing an over-limit mark itself removes only that mark.
  const marked = expandBranch(reopened, 50, child('late', 300, 50), 'root');
  expect(marked.read).toBe(false);
  expect(collapseBranch(marked.state, `dir_300_1_${hex(300)}`).state.limited.size).toBe(0);
});

it('retries a failed continuation only when the budget allows, and never silently (A-J3)', () => {
  const wide = child('wide', 1, 120);
  let state = opened(EMPTY_SOURCE_TREE, wide, names(50), 120, 'next_1');
  const continued = continueBranch(state, 50, wide.directoryId);
  state = settleBranch(continued.state, wide.directoryId, { failure: new ApiClientError('timeout') });
  const failed = state.branches.get(wide.directoryId)!;
  expect(canContinue(state, 50, failed)).toBe(true);
  const retried = retryBranch(state, 50, wide.directoryId);
  expect(retried).toMatchObject({ read: true, cursor: 'next_1' });
  // A sibling then uses the remaining budget: the retry is refused and reports that it cannot read here.
  for (let index = 0; index < 8; index++) state = opened(state, child(`sibling ${index}`, 10 + index, 50), names(50, 200 + index * 50), 50, null);
  expect(mountedRows(50, state)).toBe(SOURCE_TREE_ROW_LIMIT);
  expect(canContinue(state, 50, state.branches.get(wide.directoryId)!)).toBe(false);
  const refused = retryBranch(state, 50, wide.directoryId);
  expect(refused).toMatchObject({ read: false, cursor: null });
  expect(refused.state).toBe(state);
});

it('offers a failed first page again only while its read still fits the row budget (A-J3 round 2)', () => {
  const owner = child('late', 1, 120);
  let state = expandBranch(EMPTY_SOURCE_TREE, 50, owner, 'root').state;
  state = settleBranch(state, owner.directoryId, { failure: new ApiClientError('timeout') });
  expect(canRetry(state, 50, state.branches.get(owner.directoryId)!)).toBe(true);
  expect(retryBranch(state, 50, owner.directoryId)).toMatchObject({ read: true, cursor: null });
  // Siblings then fill the budget to 475 rows: a 50-row first page no longer fits.
  for (let index = 0; index < 17; index++) state = opened(state, child(`module ${index}`, 10 + index, 500), names(25, 100 + index * 25), 25, null);
  expect(mountedRows(50, state)).toBe(475);
  const failed = state.branches.get(owner.directoryId)!;
  expect(canRetry(state, 50, failed)).toBe(false);
  // Without the fix the retry silently turned the error into an over-limit mark and read nothing.
  const refused = retryBranch(state, 50, owner.directoryId);
  expect(refused).toMatchObject({ read: false, cursor: null });
  expect(refused.state).toBe(state);
  expect(refused.state.branches.get(owner.directoryId)!.status).toBe('failed');
  // A small directory whose first page still fits keeps its retry.
  const small = child('small', 2, 20);
  let tight = expandBranch(state, 50, small, 'root').state;
  tight = settleBranch(tight, small.directoryId, { failure: new ApiClientError('timeout') });
  expect(canRetry(tight, 50, tight.branches.get(small.directoryId)!)).toBe(true);
});

it('announces the start and the complete or partial outcome of each settled read', () => {
  const owner = child('src', 1, 120);
  const started = expandBranch(EMPTY_SOURCE_TREE, 50, owner, 'root');
  expect(started.state.announcement).toEqual({ kind: 'loading', directoryId: owner.directoryId, name: 'src' });
  const partial = settleBranch(started.state, owner.directoryId, { page: page(owner, names(50), 120, 'next_1') });
  expect(partial.announcement).toEqual({ kind: 'loaded', name: 'src', count: 50, total: 120 });
  const small = child('one', 2, 1);
  const complete = opened(partial, small, names(1, 500), 1, null);
  expect(complete.announcement).toEqual({ kind: 'loaded', name: 'one', count: 1, total: 1 });
  // Collapsing a pending branch cancels its read and clears its loading announcement; a late settle changes nothing.
  const gone = collapseBranch(started.state, owner.directoryId).state;
  expect(gone.announcement).toBeNull();
  expect(settleBranch(gone, owner.directoryId, { page: page(owner, names(50), 120, 'next_1') })).toBe(gone);
  // Another directory's pending announcement survives an unrelated collapse, and a settled outcome is kept.
  const other = expandBranch(complete, 50, child('other', 3, 10), 'root').state;
  expect(collapseBranch(other, small.directoryId).state.announcement).toEqual({ kind: 'loading', directoryId: `dir_3_1_${hex(3)}`, name: 'other' });
  expect(collapseBranch(complete, owner.directoryId).state.announcement).toEqual(complete.announcement);
});

it('explains preview availability from server declarations and the reported runtime only', () => {
  const entry = { declaredViewable: true, sizeBytes: '8388608' };
  expect(sourcePreviewNotice(entry, '262144')).toBe('available');
  expect(sourcePreviewNotice({ ...entry, sizeBytes: '8388609' }, '262144')).toBe('too-large');
  expect(sourcePreviewNotice({ ...entry, declaredViewable: false }, '262144')).toBe('not-viewable');
  expect(sourcePreviewNotice({ ...entry, sizeBytes: null }, '262144')).toBe('available');
  expect(sourcePreviewNotice(entry, '3')).toBe('runtime-disabled');
  // A display label never participates: only declarations and the recorded size decide.
  expect(sourcePreviewNotice({ declaredViewable: true, sizeBytes: '1' }, '0')).toBe('runtime-disabled');
});
