import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import type { RevisionDirectory, RevisionDirectoryChild, RevisionDirectoryEntry } from '../api/generated';
import { ApiClientError } from '../api/errors';
import { sourceDirectoryPath, sourceFilePath } from '../app/paths';
import type { SourceSelection, SourceSnapshotPin } from '../app/paths';
import { formatExactBytes } from '../copy/format';
import { sourceCopy as copy } from '../copy/sources';
import { message, textMessage } from '../shared/messages';
import { restoreSettledFocus } from '../shared/departingFocus';
import { usePrivateTransport } from '../session/PrivateTransport';
import { beginSourceRead, bindDirectory, directoryReadRoute, removedDirectory, sourcePreviewNotice, sourceReadMessage } from './navigation';
import { SOURCE_TREE_ROW_LIMIT, acceptBranchPage, collapseBranch, continuationCost, entryIdentity, expansionCost, failBranch, startBranch, withinRowLimit } from './tree';
import type { SourceBranch, SourceBranches } from './tree';

/** Opaque identities use only [A-Za-z0-9_-], so they form valid, unique element IDs. */
const regionId = (directoryId: string) => `source-tree-${directoryId}`;

type Props = {
  selected: SourceSelection; page: RevisionDirectory; basePath: string; pin: SourceSnapshotPin | null;
  maximumChunkBytes: string; onDeleted: (failure: unknown) => void;
};

/**
 * One directory page as a disclosure list (#188). Expanding a directory reads only that directory's first page;
 * each further page is one explicit request. Links carry opaque revision-bound identities and never display labels.
 */
export function SourceTree({ selected, page, basePath, pin, maximumChunkBytes, onDeleted }: Props) {
  const { client } = usePrivateTransport(basePath);
  const [branches, setBranches] = useState<SourceBranches>(new Map());
  // Rows over the budget are explained in place instead of read: an expansion stays open with no request.
  const [limited, setLimited] = useState<ReadonlySet<string>>(new Set());
  const current = useRef(branches); current.current = branches;
  const reads = useRef(new Map<string, { token: number; stop: () => void }>());
  const tokens = useRef(0);
  const settled = useRef<{ from: Element | null; directoryId: string; index: number } | null>(null);
  const root = useRef<HTMLUListElement>(null);
  const snapshot = { metadataVersion: page.metadataVersion, sourceSha256: page.sourceSha256 };
  const pageRows = page.items.length;
  useEffect(() => () => { for (const read of reads.current.values()) read.stop(); reads.current.clear(); }, []);
  useLayoutEffect(() => {
    const pending = settled.current;
    if (!pending) return;
    const branch = branches.get(pending.directoryId);
    if (branch?.status === 'loading') return;
    settled.current = null;
    // A completed read hands focus to its first new entry; a failed or refused one to the recovery in its region.
    const entry = branch?.items[pending.index];
    const fallback = (entry ? root.current?.querySelector<HTMLElement>(`[data-source-entry="${entryIdentity(entry)}"]`) : null)
      ?? document.getElementById(regionId(pending.directoryId))?.querySelector<HTMLElement>('button:not(:disabled), a[href]') ?? null;
    restoreSettledFocus(pending.from, fallback);
  }, [branches]);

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
    }, state => {
      if (!owned() || state.state === 'loading') return;
      reads.current.delete(directoryId);
      setBranches(branches => {
        const branch = branches.get(directoryId);
        if (!branch) return branches;
        if (state.state === 'failed') return failBranch(branches, directoryId, state.failure);
        try {
          return new Map(branches).set(directoryId, acceptBranchPage(branch, state.value));
        } catch (failure) { return failBranch(branches, directoryId, failure); }
      });
    }, failure => { if (owned()) onDeleted(failure); });
    reads.current.set(directoryId, { token, stop: halt });
  }

  function expand(child: RevisionDirectoryChild, parentId: string) {
    const cost = expansionCost(child);
    if (!withinRowLimit(pageRows, current.current, cost)) { setLimited(set => new Set(set).add(child.directoryId)); return; }
    setLimited(set => { const next = new Set(set); next.delete(child.directoryId); return next; });
    const next = startBranch(current.current, child, parentId, cost);
    current.current = next; setBranches(next);
    read(child.directoryId);
  }

  function collapse(directoryId: string) {
    const { branches: next, discarded } = collapseBranch(current.current, directoryId);
    for (const id of discarded) stop(id);
    current.current = next; setBranches(next);
    setLimited(set => { const kept = new Set(set); kept.delete(directoryId); for (const id of discarded) kept.delete(id); return kept; });
  }

  function more(branch: SourceBranch, control: Element | null) {
    const cost = continuationCost(branch);
    if (branch.nextCursor === null || !withinRowLimit(pageRows, current.current, cost)) return;
    settled.current = { from: control, directoryId: branch.directoryId, index: branch.items.length };
    const child: RevisionDirectoryChild = { kind: 'directory', directoryId: branch.directoryId, displayName: branch.displayName, sourceFileCount: branch.sourceFileCount };
    const next = startBranch(current.current, child, branch.parentId, cost);
    current.current = next; setBranches(next);
    read(branch.directoryId, branch.nextCursor);
  }

  function retry(branch: SourceBranch, control: Element | null) {
    const child: RevisionDirectoryChild = { kind: 'directory', directoryId: branch.directoryId, displayName: branch.displayName, sourceFileCount: branch.sourceFileCount };
    if (branch.total !== null) { if (branch.nextCursor !== null) more(branch, control); return; }
    collapse(branch.directoryId); expand(child, branch.parentId);
    settled.current = { from: control, directoryId: branch.directoryId, index: 0 };
  }

  const directoryLink = (directoryId: string) => sourceDirectoryPath(basePath, selected, directoryId, undefined, pin ?? undefined);

  // Render helpers, not nested components: a component type created per render would remount every row and drop focus.
  function ownPage(directoryId: string, name: string) {
    return <p>{message(copy.treeRowLimit, { limit: SOURCE_TREE_ROW_LIMIT })}{' '}
      <a href={directoryLink(directoryId)}>{message(copy.treeOpenDirectory, { name: <bdi>{name}</bdi> })}</a></p>;
  }

  function renderBranch(branch: SourceBranch) {
    const loading = branch.status === 'loading';
    const incomplete = branch.total !== null && branch.items.length < branch.total;
    return <>
      {branch.status === 'failed' && <div class="notice notice-error">
        <p role="alert">{sourceReadMessage(branch.failure)}</p>
        {removedDirectory(branch.failure) ? <p><a href={directoryLink('root')}>{copy.openRoot}</a></p>
          : branch.total === null || branch.nextCursor !== null ? <button type="button" onClick={event => retry(branch, event.currentTarget)}>{copy.treeRetry}</button> : null}
      </div>}
      {branch.items.length > 0 && entries(branch.items, branch.directoryId, textMessage(copy.treeContents, { name: branch.displayName }))}
      {incomplete && <p>{message(copy.treeIncomplete, { count: branch.items.length, total: branch.total!,
        remaining: branch.total! - branch.items.length })}</p>}
      {incomplete && branch.status !== 'failed' && (loading || withinRowLimit(pageRows, branches, continuationCost(branch))
        ? <button type="button" disabled={loading} onClick={event => more(branch, event.currentTarget)}>{copy.treeLoadMore}</button>
        : ownPage(branch.directoryId, branch.displayName))}
      {loading && <p role="status">{copy.treeLoading}</p>}
    </>;
  }

  function entry(item: RevisionDirectoryEntry, parentId: string) {
    if (item.kind === 'file') {
      const notice = sourcePreviewNotice(item, maximumChunkBytes);
      return <li key={item.fileId} class="source-tree-entry">
        <div class="source-tree-row"><span class="source-tree-spacer" aria-hidden="true" />
          <a href={sourceFilePath(basePath, selected, item.fileId, pin ?? undefined)} data-source-entry={item.fileId}><bdi>{item.displayName}</bdi></a></div>
        <p class="source-tree-facts"><span>{copy.file}</span>{' '}
          <span>{item.sizeBytes === null ? copy.sizeNotRecorded : formatExactBytes(item.sizeBytes)}</span>{' '}
          <span>{copy.commitmentShort[item.commitment ?? 'source-input']}</span>{' '}
          <span>{item.declaredUtf8Text ? copy.declaredText : copy.declaredBinary}</span>{' '}
          <span>{notice === 'not-viewable' ? copy.notViewable : notice === 'too-large' ? copy.tooLarge : copy.declaredViewable}</span></p>
      </li>;
    }
    const branch = branches.get(item.directoryId);
    const over = limited.has(item.directoryId);
    const open = branch !== undefined || over;
    const region = regionId(item.directoryId);
    return <li key={item.directoryId} class="source-tree-entry">
      <div class="source-tree-row">
        <button type="button" class="source-tree-toggle" aria-expanded={open} {...(open ? { 'aria-controls': region } : {})}
          aria-label={textMessage(copy.treeContents, { name: item.displayName })}
          onClick={() => { if (open) collapse(item.directoryId); else expand(item, parentId); }}>
          <span class="source-tree-chevron" aria-hidden="true" />
        </button>
        <a href={directoryLink(item.directoryId)} data-source-entry={item.directoryId}><bdi>{item.displayName}</bdi></a>
      </div>
      <p class="source-tree-facts"><span>{copy.directory}</span>{' '}<span>{message(copy.descendants, { count: item.sourceFileCount })}</span></p>
      {open && <div id={region} class="source-tree-branch">
        {branch ? renderBranch(branch) : <>
          {ownPage(item.directoryId, item.displayName)}
          {withinRowLimit(pageRows, branches, expansionCost(item)) && <button type="button" onClick={event => {
            const control = event.currentTarget;
            expand(item, parentId);
            settled.current = { from: control, directoryId: item.directoryId, index: 0 };
          }}>{copy.treeRetry}</button>}
        </>}
      </div>}
    </li>;
  }

  function entries(items: readonly RevisionDirectoryEntry[], parentId: string, label: string, list?: typeof root) {
    return <ul {...(list ? { ref: list } : {})} class={list ? 'job-list source-tree' : 'source-tree-children'} aria-label={label}>
      {items.map(item => entry(item, parentId))}
    </ul>;
  }

  return <>
    <p>{copy.treeBoundary}</p>
    {BigInt(maximumChunkBytes) < 4n && <p>{copy.treePreviewDisabled}</p>}
    {entries(page.items, page.directoryId, copy.title, root)}
  </>;
}
