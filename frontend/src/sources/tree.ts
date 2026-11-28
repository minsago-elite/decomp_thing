import type { RevisionDirectory, RevisionDirectoryChild, RevisionDirectoryEntry } from '../api/generated';
import { ApiClientError } from '../api/errors';
import { SOURCE_PAGE_LIMIT } from './navigation';

/**
 * The D0 DOM/list budget (docs/web-delivery.md): one source view mounts at most 500 result rows.
 * Collapsing a directory discards its loaded entries, so retained entries never exceed mounted rows.
 */
export const SOURCE_TREE_ROW_LIMIT = 500;

/** One explicitly expanded directory. Only its own loaded pages are held; nothing below it is read. */
export interface SourceBranch {
  directoryId: string;
  /** The displayed directory this branch was expanded from: the page directory or another expanded branch. */
  parentId: string;
  displayName: string;
  sourceFileCount: number;
  items: readonly RevisionDirectoryEntry[];
  total: number | null;
  nextCursor: string | null;
  status: 'loading' | 'ready' | 'failed';
  failure: unknown;
  /** Rows held for a read in flight, so concurrent expansions cannot exceed the row budget. */
  reserved: number;
}

export type SourceBranches = ReadonlyMap<string, SourceBranch>;

/** Directories precede files; each kind keeps UTF-16 code-unit label order, exactly as the server sorts. */
export function entryPrecedes(left: RevisionDirectoryEntry, right: RevisionDirectoryEntry): boolean {
  return (left.kind === 'directory' && right.kind === 'file') || (left.kind === right.kind && left.displayName < right.displayName);
}

export const entryIdentity = (entry: RevisionDirectoryEntry) => entry.kind === 'directory' ? entry.directoryId : entry.fileId;

/** Mounted rows: the page's own entries, every expanded branch's loaded entries and the rows reserved by reads in flight. */
export function mountedRows(pageRows: number, branches: SourceBranches): number {
  let rows = pageRows;
  for (const branch of branches.values()) rows += branch.items.length + branch.reserved;
  return rows;
}

/** The most rows one first-page read can add: a directory has at most one immediate child per recorded file. */
export const expansionCost = (child: RevisionDirectoryChild) => Math.min(SOURCE_PAGE_LIMIT, child.sourceFileCount);

/** The most rows the next page of an incomplete branch can add. */
export const continuationCost = (branch: SourceBranch) =>
  branch.total === null ? SOURCE_PAGE_LIMIT : Math.min(SOURCE_PAGE_LIMIT, branch.total - branch.items.length);

export function withinRowLimit(pageRows: number, branches: SourceBranches, cost: number): boolean {
  return mountedRows(pageRows, branches) + cost <= SOURCE_TREE_ROW_LIMIT;
}

/** Start an explicit expansion or continuation. The branch keeps its loaded entries while the next page is read. */
export function startBranch(branches: SourceBranches, child: RevisionDirectoryChild, parentId: string, cost: number): Map<string, SourceBranch> {
  const next = new Map(branches);
  const existing = branches.get(child.directoryId);
  next.set(child.directoryId, existing
    ? { ...existing, status: 'loading', failure: null, reserved: cost }
    : { directoryId: child.directoryId, parentId, displayName: child.displayName, sourceFileCount: child.sourceFileCount,
      items: [], total: null, nextCursor: null, status: 'loading', failure: null, reserved: cost });
  return next;
}

/**
 * Accept one page for a branch only when it describes the expanded row and continues its loaded entries
 * in the server's deterministic order without duplicates; anything else is an inconsistent response.
 */
export function acceptBranchPage(branch: SourceBranch, page: RevisionDirectory): SourceBranch {
  const continuing = branch.total !== null;
  const items = [...branch.items, ...page.items];
  const consistent = page.directoryId === branch.directoryId && page.parentDirectoryId === branch.parentId
    && page.displayName === branch.displayName && page.sourceFileCount === branch.sourceFileCount
    && (!continuing || page.totalChildren === branch.total)
    && items.length <= page.totalChildren && (page.page.nextCursor !== null || items.length === page.totalChildren)
    && new Set(items.map(entryIdentity)).size === items.length
    && (!continuing || branch.items.length === 0 || page.items.length === 0 || entryPrecedes(branch.items.at(-1)!, page.items[0]!));
  if (!consistent) throw new ApiClientError('invalid_response');
  return { ...branch, items, total: page.totalChildren, nextCursor: page.page.nextCursor, status: 'ready', failure: null, reserved: 0 };
}

export function failBranch(branches: SourceBranches, directoryId: string, failure: unknown): Map<string, SourceBranch> {
  const next = new Map(branches);
  const branch = branches.get(directoryId);
  if (branch) next.set(directoryId, { ...branch, status: 'failed', failure, reserved: 0 });
  return next;
}

/** Collapse a branch: discard it and every branch expanded below it, returning the discarded identities. */
export function collapseBranch(branches: SourceBranches, directoryId: string): { branches: Map<string, SourceBranch>; discarded: string[] } {
  const next = new Map(branches);
  const discarded: string[] = [];
  const pending = [directoryId];
  while (pending.length > 0) {
    const id = pending.pop()!;
    if (!next.delete(id)) continue;
    discarded.push(id);
    for (const branch of next.values()) if (branch.parentId === id) pending.push(branch.directoryId);
  }
  return { branches: next, discarded };
}
