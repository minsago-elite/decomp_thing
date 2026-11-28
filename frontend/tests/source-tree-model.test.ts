// @vitest-environment node
import { expect, it } from 'vitest';
import type { RevisionDirectory, RevisionDirectoryChild, RevisionDirectoryEntry } from '../src/api/generated';
import { ApiClientError } from '../src/api/errors';
import { sourcePreviewNotice } from '../src/sources/navigation';
import { SOURCE_TREE_ROW_LIMIT, acceptBranchPage, collapseBranch, continuationCost, entryPrecedes, expansionCost, failBranch, mountedRows, startBranch, withinRowLimit } from '../src/sources/tree';

// Synthetic captured DTOs only: no DOM, transport, server or browser.
const selected = { jobId: 'a'.repeat(32), runId: 'run_1', revisionId: 'revision_1' };
const hex = (value: number) => value.toString(16).padStart(64, '0');
const file = (name: string, index: number): RevisionDirectoryEntry => ({ kind: 'file', fileId: `file_${index}_${hex(index)}`, displayName: name,
  sizeBytes: '1', sha256: hex(index), declaredUtf8Text: true, declaredViewable: true, commitment: 'source-input' });
const child = (name: string, index: number, files: number): RevisionDirectoryChild => ({ kind: 'directory', directoryId: `dir_${index}_1_${hex(index)}`,
  displayName: name, sourceFileCount: files });

function page(owner: RevisionDirectoryChild, items: RevisionDirectoryEntry[], total: number, nextCursor: string | null, overrides: Partial<RevisionDirectory> = {}): RevisionDirectory {
  return { binding: selected, authority: 'source-input-commitments', sourceSha256: 'b'.repeat(64), metadataVersion: 'c'.repeat(64),
    directoryId: owner.directoryId, parentDirectoryId: 'root', displayName: owner.displayName, depth: 1,
    breadcrumbs: [{ directoryId: 'root', displayName: null }, { directoryId: owner.directoryId, displayName: owner.displayName }],
    omittedAncestors: 0, emptyDirectories: 'not-recorded', sourceFileCount: owner.sourceFileCount, totalChildren: total, items,
    page: { limit: 50, snapshotVersion: 'c'.repeat(64), nextCursor }, ...overrides };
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
  const first = Array.from({ length: 50 }, (_, index) => file(`f${String(index).padStart(3, '0')}.c`, index));
  const second = Array.from({ length: 50 }, (_, index) => file(`f${String(index + 50).padStart(3, '0')}.c`, index + 50));
  const started = startBranch(new Map(), owner, 'root', expansionCost(owner)).get(owner.directoryId)!;
  expect(started).toMatchObject({ status: 'loading', reserved: 50, items: [], total: null });
  const loaded = acceptBranchPage(started, page(owner, first, 120, 'next_1'));
  expect(loaded).toMatchObject({ status: 'ready', reserved: 0, total: 120, nextCursor: 'next_1' });
  expect(continuationCost(loaded)).toBe(50);
  const continued = acceptBranchPage({ ...loaded, status: 'loading', reserved: 50 }, page(owner, second, 120, 'next_2'));
  expect(continued.items).toHaveLength(100);
  expect(continuationCost(continued)).toBe(20);
  const refused: Array<[string, RevisionDirectory]> = [
    ['rewound order', page(owner, first.slice(0, 10), 120, 'next_3')],
    ['changed total', page(owner, second.map((entry, index) => ({ ...entry, displayName: `g${index}` })), 121, 'next_3')],
    ['foreign parent', page(owner, first, 120, 'next_1', { parentDirectoryId: `dir_9_1_${hex(9)}` })],
    ['relabelled row', page(owner, first, 120, 'next_1', { displayName: 'other' })],
    ['changed recorded count', page(owner, first, 120, 'next_1', { sourceFileCount: 121 })],
    ['other directory', page(owner, first, 120, 'next_1', { directoryId: `dir_8_1_${hex(8)}` })],
  ];
  for (const [name, response] of refused) {
    const branch = name === 'rewound order' || name === 'changed total' ? loaded : started;
    expect(() => acceptBranchPage(branch, response), name).toThrow(ApiClientError);
  }
  // A final page must complete the branch; an early end without a continuation is inconsistent.
  expect(() => acceptBranchPage(started, page(owner, first, 120, null))).toThrow(ApiClientError);
  // Duplicate identities across pages are refused even when labels keep order.
  const duplicate: RevisionDirectoryEntry = { ...(second[0] as Extract<RevisionDirectoryEntry, { kind: 'file' }>), fileId: (first[0] as { fileId: string }).fileId };
  expect(() => acceptBranchPage(loaded, page(owner, [duplicate], 120, 'next_3'))).toThrow(ApiClientError);
});

it('keeps mounted rows and in-flight reservations within the D0 row budget and frees collapsed descendants', () => {
  const owners = Array.from({ length: 12 }, (_, index) => child(`module ${index}`, index + 1, 1000));
  let branches: ReadonlyMap<string, ReturnType<typeof acceptBranchPage>> = new Map();
  let expanded = 0;
  for (const owner of owners) {
    const cost = expansionCost(owner);
    if (!withinRowLimit(50, branches, cost)) break;
    branches = startBranch(branches, owner, 'root', cost);
    expect(mountedRows(50, branches)).toBeLessThanOrEqual(SOURCE_TREE_ROW_LIMIT);
    const items = Array.from({ length: 50 }, (_, index) => child(`d${String(index).padStart(2, '0')}`, 1000 + expanded * 50 + index, 20));
    branches = new Map(branches).set(owner.directoryId, acceptBranchPage(branches.get(owner.directoryId)!, page(owner, items, 50, null)));
    expanded++;
  }
  // 50 page rows plus nine 50-row branches reach exactly 500; the tenth would exceed it.
  expect(expanded).toBe(9);
  expect(mountedRows(50, branches)).toBe(SOURCE_TREE_ROW_LIMIT);
  // A nested branch under the first module is discarded with it.
  const nestedOwner = (branches.get(owners[0]!.directoryId)!.items[0]) as RevisionDirectoryChild;
  const withNested = startBranch(branches, nestedOwner, owners[0]!.directoryId, 0);
  const { branches: collapsed, discarded } = collapseBranch(withNested, owners[0]!.directoryId);
  expect(discarded.sort()).toEqual([owners[0]!.directoryId, nestedOwner.directoryId].sort());
  expect(mountedRows(50, collapsed)).toBe(SOURCE_TREE_ROW_LIMIT - 50);
  expect(withinRowLimit(50, collapsed, expansionCost(owners[9]!))).toBe(true);
  // A failed read releases its reservation but keeps the rows it already loaded.
  const reserved = startBranch(collapsed, owners[1]!, 'root', 30);
  expect(mountedRows(50, reserved)).toBe(SOURCE_TREE_ROW_LIMIT - 50 + 30);
  const failed = failBranch(reserved, owners[1]!.directoryId, new ApiClientError('timeout')).get(owners[1]!.directoryId)!;
  expect(failed).toMatchObject({ status: 'failed', reserved: 0 });
  expect(failed.items).toHaveLength(50);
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
