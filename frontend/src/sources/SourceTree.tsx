import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import type { RevisionDirectory, RevisionDirectoryChild, RevisionDirectoryEntry } from '../api/generated';
import { ApiClientError } from '../api/errors';
import { sourceDirectoryPath, sourceFilePath } from '../app/paths';
import type { SourceSelection, SourceSnapshotPin } from '../app/paths';
import { formatExactBytes, pluralForm } from '../copy/format';
import { sourceCopy as copy } from '../copy/sources';
import { message, textMessage } from '../shared/messages';
import { restoreSettledFocus } from '../shared/departingFocus';
import { usePrivateTransport } from '../session/PrivateTransport';
import { beginSourceRead, bindDirectory, directoryReadRoute, removedDirectory, sourcePreviewNotice, sourceReadMessage } from './navigation';
import { sourceDiffPath } from './diff';
import { EMPTY_SOURCE_TREE, SOURCE_TREE_INDENT_LEVELS, SOURCE_TREE_ROW_LIMIT, canContinue, canRetry, collapseBranch, continueBranch, entryIdentity,
  expandBranch, expansionCost, retryBranch, settleBranch, withinRowLimit } from './tree';
import type { SourceBranch, SourceTreeAnnouncement, SourceTreeState } from './tree';

/** Opaque identities use only [A-Za-z0-9_-], so they form valid, unique element IDs. */
const regionId = (directoryId: string) => `source-tree-${directoryId}`;

type Props = {
  selected: SourceSelection; page: RevisionDirectory; basePath: string; pin: SourceSnapshotPin | null;
  maximumChunkBytes: string; onDeleted: (failure: unknown) => void;
};

function announcementText(announcement: SourceTreeAnnouncement): string {
  if (announcement === null) return '';
  if (announcement.kind === 'loading') return textMessage(copy.treeAnnounceLoading, { name: announcement.name });
  if (announcement.kind === 'limited') return textMessage(copy.treeAnnounceLimited, { name: announcement.name });
  const { name, count, total } = announcement;
  if (count === total) return textMessage(pluralForm(total, { one: copy.treeAnnounceCompleteOne, other: copy.treeAnnounceComplete }), { name, total });
  const remaining = total - count;
  return textMessage(pluralForm(remaining, { one: copy.treeAnnouncePartialOne, other: copy.treeAnnouncePartial }), { name, count, total, remaining });
}

/** The forced-colors-safe disclosure mark: one stroked chevron in the current text colour. */
function Chevron() {
  return <svg class="source-tree-chevron" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false">
    <path d="M6 3.5 10.5 8 6 12.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
  </svg>;
}

/**
 * One directory page as a disclosure list (#188). Expanding a directory reads only that directory's first page;
 * each further page is one explicit request. Links carry opaque revision-bound identities and never display labels.
 */
export function SourceTree({ selected, page, basePath, pin, maximumChunkBytes, onDeleted }: Props) {
  const { client } = usePrivateTransport(basePath);
  const [state, setState] = useState<SourceTreeState>(EMPTY_SOURCE_TREE);
  // The latest state, updated synchronously with every transition: renders may lag, transitions never read a stale copy.
  const current = useRef(state);
  const reads = useRef(new Map<string, { token: number; stop: () => void }>());
  const tokens = useRef(0);
  const settled = useRef<{ from: Element | null; directoryId: string; index: number } | null>(null);
  const root = useRef<HTMLUListElement>(null);
  const snapshot = { metadataVersion: page.metadataVersion, sourceSha256: page.sourceSha256 };
  const pageRows = page.items.length;
  useEffect(() => () => { for (const read of reads.current.values()) read.stop(); reads.current.clear(); }, []);
  // A completed read whose control disappeared hands focus to its first new entry; a refused one to its region's recovery.
  // An intermediate "Load more entries" page keeps focus on that control, which stays for the next page.
  useLayoutEffect(() => {
    const pending = settled.current;
    if (!pending) return;
    const branch = state.branches.get(pending.directoryId);
    if (branch?.status === 'loading') return;
    settled.current = null;
    const entry = branch?.items[pending.index];
    const fallback = (entry ? root.current?.querySelector<HTMLElement>(`[data-source-entry="${entryIdentity(entry)}"]`) : null)
      ?? document.getElementById(regionId(pending.directoryId))?.querySelector<HTMLElement>('button:not(:disabled), a[href]') ?? null;
    restoreSettledFocus(pending.from, fallback);
  }, [state]);

  function update(transform: (state: SourceTreeState) => SourceTreeState) {
    const next = transform(current.current);
    if (next === current.current) return;
    current.current = next; setState(next);
  }

  function stop(directoryId: string) {
    reads.current.get(directoryId)?.stop();
    reads.current.delete(directoryId);
  }

  function read(directoryId: string, cursor?: string) {
    stop(directoryId);
    const token = ++tokens.current;
    const target = { ...selected, directoryId };
    const owned = () => reads.current.get(directoryId)?.token === token;
    const halt = beginSourceRead(`${directoryId}/${token}`, async signal => {
      const response = await client.get('revisionDirectory', directoryReadRoute(target, cursor), { signal });
      if (signal.aborted) throw new ApiClientError('aborted');
      // Every expanded page must belong to the same source and metadata snapshot as the page it expands.
      return bindDirectory(response.data, target, snapshot);
    }, result => {
      if (!owned() || result.state === 'loading') return;
      reads.current.delete(directoryId);
      update(tree => settleBranch(tree, directoryId, result.state === 'ready' ? { page: result.value } : { failure: result.failure }));
    }, failure => { if (owned()) onDeleted(failure); });
    reads.current.set(directoryId, { token, stop: halt });
  }

  function expand(child: RevisionDirectoryChild, parentId: string, control: Element | null = null) {
    const { state: next, read: reading } = expandBranch(current.current, pageRows, child, parentId);
    update(() => next);
    if (reading) read(child.directoryId);
    if (control) settled.current = { from: control, directoryId: child.directoryId, index: 0 };
  }

  function collapse(directoryId: string) {
    const { state: next, discarded } = collapseBranch(current.current, directoryId);
    for (const id of discarded) stop(id);
    update(() => next);
  }

  function more(branch: SourceBranch, control: Element) {
    const { state: next, cursor } = continueBranch(current.current, pageRows, branch.directoryId);
    if (cursor === null) return;
    settled.current = { from: control, directoryId: branch.directoryId, index: branch.items.length };
    update(() => next);
    read(branch.directoryId, cursor);
  }

  function retry(branch: SourceBranch, control: Element) {
    const { state: next, read: reading, cursor } = retryBranch(current.current, pageRows, branch.directoryId);
    if (next === current.current) return;
    settled.current = { from: control, directoryId: branch.directoryId, index: branch.items.length };
    update(() => next);
    if (reading) read(branch.directoryId, cursor ?? undefined);
  }

  const directoryLink = (directoryId: string) => sourceDirectoryPath(basePath, selected, directoryId, undefined, pin ?? undefined);

  // Render helpers, not nested components: a component type created per render would remount every row and drop focus.
  function ownPage(directoryId: string, name: string) {
    return <p>{message(copy.treeRowLimit, { limit: SOURCE_TREE_ROW_LIMIT })}{' '}
      <a href={directoryLink(directoryId)}>{message(copy.treeOpenDirectory, { name: <bdi>{name}</bdi> })}</a></p>;
  }

  function renderBranch(branch: SourceBranch, depth: number) {
    const loading = branch.status === 'loading';
    const remaining = branch.total === null ? 0 : branch.total - branch.items.length;
    const continuable = canContinue(state, pageRows, branch);
    return <>
      {branch.status === 'failed' && <div class="notice notice-error">
        <p role="alert">{sourceReadMessage(branch.failure)}</p>
        {removedDirectory(branch.failure)
          // The selector is gone from this revision: recover unpinned, from the revision root or a comparison.
          ? <p><a href={sourceDirectoryPath(basePath, selected)}>{copy.openRoot}</a>{' '}<a href={sourceDiffPath(basePath, selected)}>{copy.compareRevisions}</a></p>
          // A retry is offered only when its read still fits the row budget; otherwise the directory's own page reads it.
          : canRetry(state, pageRows, branch) ? <button type="button" onClick={event => retry(branch, event.currentTarget)}>{copy.treeRetry}</button>
          : branch.total === null || branch.nextCursor !== null ? ownPage(branch.directoryId, branch.displayName) : null}
      </div>}
      {branch.items.length > 0 && entries(branch.items, branch.directoryId, textMessage(copy.treeContents, { name: branch.displayName }), depth)}
      {remaining > 0 && <p>{textMessage(pluralForm(remaining, { one: copy.treeIncompleteOne, other: copy.treeIncomplete }),
        { count: branch.items.length, total: branch.total!, remaining })}</p>}
      {remaining > 0 && branch.status !== 'failed' && (loading || continuable
        ? <button type="button" disabled={loading} onClick={event => more(branch, event.currentTarget)}>{copy.treeLoadMore}</button>
        : ownPage(branch.directoryId, branch.displayName))}
      {loading && <p>{copy.treeLoading}</p>}
    </>;
  }

  function entry(item: RevisionDirectoryEntry, parentId: string, depth: number) {
    if (item.kind === 'file') {
      const notice = sourcePreviewNotice(item, maximumChunkBytes);
      const manifestOnly = item.commitment === 'manifest-digest';
      return <li key={item.fileId} class="source-tree-entry">
        <div class="source-tree-row"><span class="source-tree-spacer" aria-hidden="true" />
          <a href={sourceFilePath(basePath, selected, item.fileId, pin ?? undefined)} data-source-entry={item.fileId}><bdi>{item.displayName}</bdi></a></div>
        <p class="source-tree-facts"><span>{copy.file}</span>{' '}
          {/* A manifest entry's short commitment already says its size is not recorded. */}
          {!manifestOnly && <><span>{item.sizeBytes === null ? copy.sizeNotRecorded : formatExactBytes(item.sizeBytes)}</span>{' '}</>}
          <span>{copy.commitmentShort[item.commitment ?? 'source-input']}</span>{' '}
          <span>{item.declaredUtf8Text ? copy.declaredText : copy.declaredBinary}</span>{' '}
          <span>{notice === 'not-viewable' ? copy.notViewable : notice === 'too-large' ? copy.tooLarge : copy.declaredViewable}</span></p>
      </li>;
    }
    const branch = state.branches.get(item.directoryId);
    const over = state.limited.has(item.directoryId);
    const open = branch !== undefined || over;
    const region = regionId(item.directoryId);
    // Indentation stops after a few levels so deep paths stay readable at 320 px; deeper levels state their depth.
    const capped = depth + 1 > SOURCE_TREE_INDENT_LEVELS;
    return <li key={item.directoryId} class="source-tree-entry">
      <div class="source-tree-row">
        <button type="button" class="source-tree-toggle" aria-expanded={open} {...(open ? { 'aria-controls': region } : {})}
          aria-label={textMessage(copy.treeContents, { name: item.displayName })}
          onClick={() => { if (open) collapse(item.directoryId); else expand(item, parentId); }}>
          <Chevron />
        </button>
        <a href={directoryLink(item.directoryId)} data-source-entry={item.directoryId}><bdi>{item.displayName}</bdi></a>
      </div>
      <p class="source-tree-facts"><span>{copy.directory}</span>{' '}<span>{message(copy.descendants, { count: item.sourceFileCount })}</span></p>
      {open && <div id={region} class={capped ? 'source-tree-branch source-tree-branch-capped' : 'source-tree-branch'} data-depth={depth + 1}>
        {/* The stated level counts from the revision root, as the breadcrumbs do, even on a subdirectory's own page. */}
        {capped && <p class="source-tree-depth">{message(copy.treeDepth, { depth: page.depth + depth + 1, name: <bdi>{item.displayName}</bdi> })}</p>}
        {branch ? renderBranch(branch, depth + 1) : <>
          {ownPage(item.directoryId, item.displayName)}
          {withinRowLimit(pageRows, state, expansionCost(item)) && <button type="button"
            onClick={event => expand(item, parentId, event.currentTarget)}>{copy.treeLoadHere}</button>}
        </>}
      </div>}
    </li>;
  }

  function entries(items: readonly RevisionDirectoryEntry[], parentId: string, label: string, depth: number, list?: typeof root) {
    return <ul {...(list ? { ref: list } : {})} class={list ? 'job-list source-tree' : 'source-tree-children'} aria-label={label}>
      {items.map(item => entry(item, parentId, depth))}
    </ul>;
  }

  return <>
    <p>{copy.treeBoundary}</p>
    {BigInt(maximumChunkBytes) < 4n && <p>{copy.treePreviewDisabled}</p>}
    {/* One persistent polite region reports each expansion's start and settled outcome; failures use their own alert. */}
    <p class="sr-only" role="status" aria-live="polite" data-source-tree-status="">{announcementText(state.announcement)}</p>
    {entries(page.items, page.directoryId, copy.title, 0, root)}
  </>;
}
