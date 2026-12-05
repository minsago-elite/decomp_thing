import type { RevisionDirectory, RevisionDirectoryChild, RevisionDirectoryEntry } from '../api/generated';
import { ApiClientError } from '../api/errors';
import { SOURCE_PAGE_LIMIT } from './navigation';

/**
 * The D0 DOM/list budget (docs/web-delivery.md): one source view mounts at most 500 result rows.
 * Collapsing a directory discards its loaded entries, so retained entries never exceed mounted rows.
 */
export const SOURCE_TREE_ROW_LIMIT = 500;

/** Nested branches indent only this many levels; deeper levels name their depth instead of indenting further. */
export const SOURCE_TREE_INDENT_LEVELS = 6;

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

/** What the tree's one persistent polite status region last reported. */
export type SourceTreeAnnouncement =
  | { kind: 'loading'; directoryId: string; name: string }
  | { kind: 'limited'; directoryId: string; name: string }
  | { kind: 'loaded'; name: string; count: number; total: number }
  | null;

/**
 * Every branch transition goes through this one immutable value, so a settling read and a user action can never
 * overwrite each other with a stale copy.
 */
export interface SourceTreeState {
  branches: ReadonlyMap<string, SourceBranch>;
  /** Directories shown open without a read because the row budget was reached, keyed to the directory they sit in. */
  limited: ReadonlyMap<string, string>;
  announcement: SourceTreeAnnouncement;
}

export const EMPTY_SOURCE_TREE: SourceTreeState = { branches: new Map(), limited: new Map(), announcement: null };

/** Directories precede files; each kind keeps UTF-16 code-unit label order, exactly as the server sorts. */
export function entryPrecedes(left: RevisionDirectoryEntry, right: RevisionDirectoryEntry): boolean {
  return (left.kind === 'directory' && right.kind === 'file') || (left.kind === right.kind && left.displayName < right.displayName);
}

export const entryIdentity = (entry: RevisionDirectoryEntry) => entry.kind === 'directory' ? entry.directoryId : entry.fileId;

/** Mounted rows: the page's own entries, every expanded branch's loaded entries and the rows reserved by reads in flight. */
export function mountedRows(pageRows: number, state: SourceTreeState): number {
  let rows = pageRows;
  for (const branch of state.branches.values()) rows += branch.items.length + branch.reserved;
  return rows;
}

/** The most rows one first-page read can add: a directory has at most one immediate child per recorded file. */
export const expansionCost = (child: RevisionDirectoryChild) => Math.min(SOURCE_PAGE_LIMIT, child.sourceFileCount);

/** The most rows the next page of an incomplete branch can add. */
export const continuationCost = (branch: SourceBranch) =>
  branch.total === null ? SOURCE_PAGE_LIMIT : Math.min(SOURCE_PAGE_LIMIT, branch.total - branch.items.length);

export function withinRowLimit(pageRows: number, state: SourceTreeState, cost: number): boolean {
  return mountedRows(pageRows, state) + cost <= SOURCE_TREE_ROW_LIMIT;
}

const childOf = (branch: SourceBranch): RevisionDirectoryChild =>
  ({ kind: 'directory', directoryId: branch.directoryId, displayName: branch.displayName, sourceFileCount: branch.sourceFileCount });

/** Open a directory row: read its first page when the budget allows, otherwise mark it open without any read. */
export function expandBranch(state: SourceTreeState, pageRows: number, child: RevisionDirectoryChild, parentId: string): { state: SourceTreeState; read: boolean } {
  const limited = new Map(state.limited);
  const cost = expansionCost(child);
  if (!withinRowLimit(pageRows, state, cost)) {
    limited.set(child.directoryId, parentId);
    // The refusal is announced too, so an earlier "Loaded …" message never stands in for it.
    return { state: { ...state, limited, announcement: { kind: 'limited', directoryId: child.directoryId, name: child.displayName } }, read: false };
  }
  limited.delete(child.directoryId);
  const branches = new Map(state.branches);
  branches.set(child.directoryId, { directoryId: child.directoryId, parentId, displayName: child.displayName,
    sourceFileCount: child.sourceFileCount, items: [], total: null, nextCursor: null, status: 'loading', failure: null, reserved: cost });
  return { state: { branches, limited, announcement: { kind: 'loading', directoryId: child.directoryId, name: child.displayName } }, read: true };
}

/** Read the next page of an incomplete branch when the budget allows; the branch keeps its loaded entries meanwhile. */
export function continueBranch(state: SourceTreeState, pageRows: number, directoryId: string): { state: SourceTreeState; cursor: string | null } {
  const branch = state.branches.get(directoryId);
  if (!branch || branch.status === 'loading' || branch.nextCursor === null) return { state, cursor: null };
  const cost = continuationCost(branch);
  if (!withinRowLimit(pageRows, state, cost)) return { state, cursor: null };
  const branches = new Map(state.branches).set(directoryId, { ...branch, status: 'loading', failure: null, reserved: cost });
  return { state: { ...state, branches, announcement: { kind: 'loading', directoryId, name: branch.displayName } }, cursor: branch.nextCursor };
}

/** Whether an explicit continuation of this branch could be read now. */
export function canContinue(state: SourceTreeState, pageRows: number, branch: SourceBranch): boolean {
  return branch.nextCursor !== null && withinRowLimit(pageRows, state, continuationCost(branch));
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
    && page.items.length > 0 && items.length <= page.totalChildren
    // A continuation is advertised exactly while entries remain, never after the last one.
    && (page.page.nextCursor !== null) === (items.length < page.totalChildren)
    && new Set(items.map(entryIdentity)).size === items.length
    && (!continuing || branch.items.length === 0 || entryPrecedes(branch.items.at(-1)!, page.items[0]!));
  if (!consistent) throw new ApiClientError('invalid_response');
  return { ...branch, items, total: page.totalChildren, nextCursor: page.page.nextCursor, status: 'ready', failure: null, reserved: 0 };
}

/** Settle the one read in flight for a branch. A branch collapsed meanwhile stays collapsed. */
export function settleBranch(state: SourceTreeState, directoryId: string, outcome: { page: RevisionDirectory } | { failure: unknown }): SourceTreeState {
  const branch = state.branches.get(directoryId);
  if (!branch || branch.status !== 'loading') return state;
  let next: SourceBranch;
  if ('page' in outcome) {
    try { next = acceptBranchPage(branch, outcome.page); }
    catch (failure) { next = { ...branch, status: 'failed', failure, reserved: 0 }; }
  } else next = { ...branch, status: 'failed', failure: outcome.failure, reserved: 0 };
  const branches = new Map(state.branches).set(directoryId, next);
  const announcement: SourceTreeAnnouncement = next.status === 'ready'
    ? { kind: 'loaded', name: next.displayName, count: next.items.length, total: next.total! } : null;
  return { ...state, branches, announcement };
}

/** Whether a failed branch's read could be retried now: its first page or its next page must still fit the budget. */
export function canRetry(state: SourceTreeState, pageRows: number, branch: SourceBranch): boolean {
  return branch.total === null ? withinRowLimit(pageRows, state, expansionCost(childOf(branch))) : canContinue(state, pageRows, branch);
}

/** Retry a failed branch: its first page again, or its next page, only when the budget allows that read. */
export function retryBranch(state: SourceTreeState, pageRows: number, directoryId: string): { state: SourceTreeState; read: boolean; cursor: string | null } {
  const branch = state.branches.get(directoryId);
  if (!branch || branch.status !== 'failed' || !canRetry(state, pageRows, branch)) return { state, read: false, cursor: null };
  if (branch.total !== null) {
    const ready = { ...state, branches: new Map(state.branches).set(directoryId, { ...branch, status: 'ready' as const, failure: null }) };
    const continued = continueBranch(ready, pageRows, directoryId);
    return continued.cursor === null ? { state, read: false, cursor: null } : { state: continued.state, read: true, cursor: continued.cursor };
  }
  const collapsed = collapseBranch(state, directoryId).state;
  const expanded = expandBranch(collapsed, pageRows, childOf(branch), branch.parentId);
  return { state: expanded.state, read: expanded.read, cursor: null };
}

/**
 * Collapse a directory: discard its branch, every branch expanded below it and every over-limit mark inside any of
 * them, returning the discarded branch identities whose reads must stop.
 */
export function collapseBranch(state: SourceTreeState, directoryId: string): { state: SourceTreeState; discarded: string[] } {
  const branches = new Map(state.branches);
  const discarded: string[] = [];
  const pending = [directoryId];
  while (pending.length > 0) {
    const id = pending.pop()!;
    if (!branches.delete(id)) continue;
    discarded.push(id);
    for (const branch of branches.values()) if (branch.parentId === id) pending.push(branch.directoryId);
  }
  const gone = new Set([directoryId, ...discarded]);
  const limited = new Map([...state.limited].filter(([id, parentId]) => !gone.has(id) && !gone.has(parentId)));
  // A cancelled read must not leave its "Loading contents of …" announcement standing.
  const announcement = state.announcement?.kind === 'loading' && gone.has(state.announcement.directoryId) ? null : state.announcement;
  return { state: { branches, limited, announcement }, discarded };
}
