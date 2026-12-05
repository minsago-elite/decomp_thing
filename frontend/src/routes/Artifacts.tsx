import type { RefObject } from 'preact';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { useLocation } from 'preact-iso/router';
import { ApiClientError, withApiFailureReference } from '../api/errors';
import type { Artifact, Artifacts as ArtifactPage } from '../api/generated';
import { appPath, jobPath, runPath } from '../app/paths';
import { artifactCopy, jobArtifactCopy as copy } from '../copy/artifacts';
import { jobCopy } from '../copy/job';
import { ArtifactEntry, artifactCatalogRoute, bindArtifactCatalog } from '../jobs/ArtifactCatalog';
import { jobArtifactAddress, jobArtifactsPath } from '../jobs/artifactAddress';
import type { JobArtifactAddress } from '../jobs/artifactAddress';
import { forgetAttemptCommandForDeletedJob } from '../jobs/attemptCommandRecovery';
import { onLibraryChange } from '../jobs/libraryChannel';
import { usePrivateTransport } from '../session/PrivateTransport';
import type { BrowserSession } from '../session/session';
import { useSession } from '../session/useSession';
import { focusSurvivingNotice, onRouteTraversal, sameTabNavigationLink, useDepartingFocus } from '../shared/departingFocus';
import { message, textMessage } from '../shared/messages';
import { isDeletedJob } from '../shared/retainMetadata';

type CatalogFailure = 'stale-run' | 'stale-revision' | 'expired' | 'busy' | 'failed';
type DetailFailure = 'missing' | 'changed' | 'busy' | 'failed';

function catalogFailure(failure: unknown): CatalogFailure {
  if (!(failure instanceof ApiClientError)) return 'failed';
  if (failure.serverCode === 'RUN_NOT_FOUND') return 'stale-run';
  if (failure.serverCode === 'REVISION_NOT_FOUND') return 'stale-revision';
  if (failure.status === 410 || ['CURSOR_EXPIRED', 'INVALID_CURSOR'].includes(failure.serverCode ?? '')) return 'expired';
  return failure.status === 429 ? 'busy' : 'failed';
}

function detailFailure(failure: unknown): DetailFailure {
  if (!(failure instanceof ApiClientError)) return 'failed';
  if (failure.status === 404) return 'missing';
  if (failure.status === 409 || failure.serverCode === 'ARTIFACT_CHANGED') return 'changed';
  return failure.status === 429 ? 'busy' : 'failed';
}

/** The detail read must describe exactly the saved identity, inside this job, with its catalog states. */
function bindArtifact(data: Artifact, jobId: string, artifactId: string): Artifact {
  if (data.artifactId !== artifactId || data.binding.jobId !== jobId || data.binding.runId === null
    || data.family === undefined || data.verification === undefined || data.content === undefined) {
    throw new ApiClientError('invalid_response');
  }
  return data;
}

function AttemptFact({ basePath, jobId, runId }: { basePath: string; jobId: string; runId: string }) {
  return <dl class="job-facts"><dt>{copy.attempt}</dt><dd><a href={runPath(basePath, jobId, runId)}
    aria-label={textMessage(copy.openAttempt, { runId })}><code>{runId}</code></a></dd></dl>;
}

type Read<T, F> = { key: string; loading: boolean; data: T | null; failure: F | null; error: unknown };

/**
 * Job Artifacts (#551): one bounded, server-authorized catalog page for every attempt or one attempt/revision, with
 * the filter, page and inspected artifact kept in the address (#495). Links push deliberate navigation; Refresh and
 * the cleanup of an invalid address or expired page replace the entry. A saved identity the server no longer
 * recognizes is explained in place with that identity, never swapped for another attempt, revision or file.
 */
function Catalog({ jobId, basePath, route, onDeleted }: {
  jobId: string; basePath: string; route: RefObject<HTMLElement>; onDeleted: (failure: unknown) => void;
}) {
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  const location = useLocation();
  const { client } = usePrivateTransport(basePath);
  const search = new URL(location.url || window.location.href, window.location.origin).search;
  let saved: JobArtifactAddress | null = null;
  try { saved = jobArtifactAddress(search); } catch { /* explained below; nothing is read */ }
  const [refresh, setRefresh] = useState(0);
  const moveFocus = useRef<{
    from: Element; to: 'list' | 'detail' | 'inspect'; inspectId?: string | undefined; onlyIfRemoved?: boolean;
  } | null>(null);
  const focusLink = (event: MouseEvent, to: 'list' | 'detail' | 'inspect', inspectId?: string) => {
    const from = sameTabNavigationLink(event);
    if (from && from === document.activeElement) moveFocus.current = { from, to, inspectId };
  };
  const listHeading = useRef<HTMLHeadingElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const selectedRow = useRef<HTMLLIElement>(null);
  const listRows = useRef<HTMLUListElement>(null);
  const detailError = useRef<HTMLParagraphElement>(null);
  const inspectedByControl = useRef<string | null>(null);
  useLayoutEffect(() => {
    const target = moveFocus.current;
    moveFocus.current = null;
    inspectedByControl.current = null;
    if (!target || (document.activeElement !== target.from && document.activeElement !== document.body)) return;
    if (target.onlyIfRemoved && target.from.isConnected) return;
    if (target.to === 'detail') {
      inspectedByControl.current = target.inspectId ?? null;
      detailHeading.current?.focus();
    } else {
      const origin = target.to === 'inspect' && target.inspectId
        ? listRows.current?.querySelector<HTMLAnchorElement>(`a[data-inspect="${target.inspectId}"]`) : null;
      (origin ?? listHeading.current)?.focus();
    }
  }, [search, refresh]);
  // A deletion or new attempt in another tab re-reads this view rather than leaving stale entries on screen.
  useEffect(() => onLibraryChange(basePath, () => {
    const from = document.activeElement;
    if (from && route.current?.contains(from)) moveFocus.current = { from, to: 'list', onlyIfRemoved: true };
    setRefresh(value => value + 1);
  }), [basePath, route]);

  const run = saved?.run ?? null, revision = saved?.revision ?? null, cursor = saved?.cursor ?? null, artifact = saved?.artifact ?? null;
  const selection = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    const onHistory = () => {
      const from = document.activeElement;
      if (!from || !route.current?.contains(from) || window.location.pathname !== jobArtifactsPath(basePath, jobId)) return;
      if (window.location.search === search) return;
      const next = new URLSearchParams(window.location.search).get('artifact');
      if (next && listRows.current?.contains(from) && from.getAttribute('data-inspect') === next) {
        moveFocus.current = { from, to: 'detail', inspectId: next };
      } else if (artifact && artifact !== next && selection.current?.contains(from)) {
        moveFocus.current = next === null
          ? { from, to: 'inspect', inspectId: artifact }
          : { from, to: 'detail', inspectId: next, onlyIfRemoved: true };
      } else {
        moveFocus.current = { from, to: 'list', onlyIfRemoved: true };
      }
    };
    return onRouteTraversal(onHistory);
  }, [artifact, basePath, jobId, route, search]);
  const listKey = saved === null ? '' : [jobId, run, revision, cursor, refresh].join('/');
  const [list, setList] = useState<Read<ArtifactPage, CatalogFailure>>({ key: '', loading: false, data: null, failure: null, error: null });
  useEffect(() => {
    if (!listKey) return undefined;
    const controller = new AbortController();
    setList({ key: listKey, loading: true, data: null, failure: null, error: null });
    void client.get('artifacts', artifactCatalogRoute(jobId, run, revision, cursor), { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      const bound = bindArtifactCatalog(response.data, jobId, run, revision);
      // Every cataloged file belongs to one attempt; an unbound entry would have no attempt to show or filter by.
      if (bound.items.some(item => item.binding.runId === null)) throw new ApiClientError('invalid_response');
      setList({ key: listKey, loading: false, data: bound, failure: null, error: null });
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (isDeletedJob(failure)) { deletedHandler.current(failure); return; }
      setList({ key: listKey, loading: false, data: null, failure: catalogFailure(failure), error: failure });
    });
    return () => { controller.abort(); };
  }, [client, listKey]);

  const detailKey = artifact === null ? '' : [jobId, artifact, refresh].join('/');
  const [detail, setDetail] = useState<Read<Artifact, DetailFailure>>({ key: '', loading: false, data: null, failure: null, error: null });
  useLayoutEffect(() => {
    // Closing retires the detail panel. Its last error must not claim focus when this ID is opened again.
    if (!detailKey) setDetail({ key: '', loading: false, data: null, failure: null, error: null });
  }, [detailKey]);
  useEffect(() => {
    if (!detailKey || artifact === null) return undefined;
    const controller = new AbortController();
    setDetail({ key: detailKey, loading: true, data: null, failure: null, error: null });
    void client.get('artifact', `/jobs/${jobId}/artifacts/${artifact}`, { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      setDetail({ key: detailKey, loading: false, data: bindArtifact(response.data, jobId, artifact), failure: null, error: null });
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (isDeletedJob(failure)) { deletedHandler.current(failure); return; }
      setDetail({ key: detailKey, loading: false, data: null, failure: detailFailure(failure), error: failure });
    });
    return () => { controller.abort(); };
  }, [client, detailKey]);

  const page = list.key === listKey ? list : { key: listKey, loading: !!listKey, data: null, failure: null, error: null };
  const selected = detail.key === detailKey ? detail : { key: detailKey, loading: !!detailKey, data: null, failure: null, error: null };
  // A detail read can finish before the list response that still contains the old descriptor.
  const [withdrawn, setWithdrawn] = useState<ReadonlyMap<string, 'changed' | 'missing'>>(new Map());
  useLayoutEffect(() => { setWithdrawn(new Map()); }, [listKey]);
  useLayoutEffect(() => {
    setWithdrawn(previous => {
      const next = new Map(previous);
      if (page.data) {
        const listed = new Set(page.data.items.map(item => item.artifactId));
        for (const id of next.keys()) if (!listed.has(id)) next.delete(id);
      }
      if (artifact && (!page.data || page.data.items.some(item => item.artifactId === artifact))) {
        if (selected.failure === 'changed' || selected.failure === 'missing') next.set(artifact, selected.failure);
        else if (selected.data) next.delete(artifact);
      }
      return next;
    });
  }, [listKey, page.data, artifact, selected.data, selected.failure]);
  useLayoutEffect(() => {
    if (!artifact || !selected.failure) return;
    const from = document.activeElement;
    const withdrawingDownload = (selected.failure === 'missing' || selected.failure === 'changed')
      && from instanceof HTMLAnchorElement && from.hasAttribute('download') && selectedRow.current?.contains(from);
    if (withdrawingDownload || (inspectedByControl.current === artifact && from === detailHeading.current)) {
      detailError.current?.focus();
    }
  }, [artifact, selected.failure]);
  const href = (next: Partial<JobArtifactAddress>) => jobArtifactsPath(basePath, jobId, { run, revision, cursor, artifact, ...next });
  /** Replace this entry, then read again even if the address was already the target. */
  const replace = (next: Partial<JobArtifactAddress>, from: HTMLButtonElement) => {
    if (from === document.activeElement) moveFocus.current = { from, to: 'list' };
    location.route(saved === null ? jobArtifactsPath(basePath, jobId) : href(next), true);
    setRefresh(value => value + 1);
  };

  if (saved === null) return <>
    <p role="alert">{copy.invalidSaved}</p>
    <button type="button" onClick={event => { replace({}, event.currentTarget); }}>{copy.showFullCatalog}</button>
  </>;

  const data = page.data;
  const listFailure = page.failure === null ? '' : withApiFailureReference({
    'stale-run': textMessage(copy.staleRun, { runId: run ?? '' }),
    'stale-revision': textMessage(copy.staleRevision, { runId: run ?? '', revisionId: revision ?? '' }),
    expired: copy.expired, busy: artifactCopy.busy, failed: artifactCopy.failed,
  }[page.failure], page.error);
  const detailFailureText = selected.failure === null ? '' : withApiFailureReference({
    missing: textMessage(copy.staleArtifact, { id: artifact ?? '' }),
    changed: textMessage(copy.changedArtifact, { id: artifact ?? '' }),
    busy: artifactCopy.busy, failed: copy.detailFailed,
  }[selected.failure], selected.error);
  const outsideFilter = selected.data !== null && ((run !== null && selected.data.binding.runId !== run)
    || (revision !== null && selected.data.binding.revisionId !== revision));

  return <>
    <p>{copy.boundary}</p>
    <p role="status">{run === null ? copy.scopeAll : revision === null
      ? message(copy.scopeRun, { runId: <code>{run}</code> })
      : message(copy.scopeRevision, { runId: <code>{run}</code>, revisionId: <code>{revision}</code> })}</p>
    {run !== null && <p><a href={href({ run: null, revision: null, cursor: null })} onClick={event => { focusLink(event, 'list'); }}>{copy.showAllAttempts}</a></p>}
    <button type="button" aria-disabled={page.loading || undefined} onClick={event => {
      if (!page.loading) replace({ cursor: null }, event.currentTarget);
    }}>{copy.refresh}</button>

    {artifact !== null && <section ref={selection} aria-labelledby="selected-artifact-title" class="artifact-selected">
      <h2 id="selected-artifact-title" ref={detailHeading} tabIndex={-1}>{copy.selectedTitle}</h2>
      <p>{message(copy.selectedIdentity, { id: <code>{artifact}</code> })}</p>
      {selected.loading && <p role="status">{copy.detailLoading}</p>}
      {detailFailureText && <p role="alert" ref={detailError} tabIndex={-1}>{detailFailureText}</p>}
      {selected.data && <>
        {outsideFilter && <p role="note">{message(copy.outsideFilter, { runId: <code>{selected.data.binding.runId ?? ''}</code> })}</p>}
        <p>{copy.detailBoundary}</p>
        <ArtifactEntry item={selected.data} />
        {selected.data.binding.runId !== null && <AttemptFact basePath={basePath} jobId={jobId} runId={selected.data.binding.runId} />}
      </>}
      <p><a href={href({ artifact: null })} onClick={event => { focusLink(event, 'inspect', artifact); }}>{copy.closeSelection}</a></p>
    </section>}

    <h2 id="artifact-list-title" ref={listHeading} tabIndex={-1}>{artifactCopy.title}</h2>
    {page.loading && <p role="status">{artifactCopy.loading}</p>}
    {listFailure && <p role="alert">{listFailure}</p>}
    {page.failure === 'expired' && <button type="button" onClick={event => { replace({ cursor: null }, event.currentTarget); }}>{copy.returnToFirst}</button>}
    {data && <>
      <p role="status">{data.items.length ? message(artifactCopy.page, { count: data.items.length }) : artifactCopy.emptyPage}</p>
      {data.unavailableFiles > 0 && <p><strong>{message(artifactCopy.unavailable, { count: data.unavailableFiles })}</strong></p>}
      <p>{artifactCopy.acceptance}</p>
      <ul ref={listRows} class="job-list" aria-labelledby="artifact-list-title">
        {data.items.map(item => item.binding.runId !== null && <li key={item.artifactId}
          ref={item.artifactId === artifact ? selectedRow : null}>
          <ArtifactEntry item={item} withdrawn={withdrawn.get(item.artifactId)} />
          <AttemptFact basePath={basePath} jobId={jobId} runId={item.binding.runId} />
          <p class="job-actions">
            {item.artifactId === artifact ? <strong aria-current="true">{copy.inspected}</strong>
              : <a href={href({ artifact: item.artifactId })} data-inspect={item.artifactId}
                onClick={event => { focusLink(event, 'detail', item.artifactId); }}
                aria-label={textMessage(copy.inspect, { name: item.displayName, runId: item.binding.runId })}>
                {message(copy.inspect, { name: <bdi>{item.displayName}</bdi>, runId: <code>{item.binding.runId}</code> })}</a>}
            {run === null && <a href={href({ run: item.binding.runId, revision: null, cursor: null })}
              onClick={event => { focusLink(event, 'list'); }}>{message(copy.onlyAttempt, { runId: <code>{item.binding.runId}</code> })}</a>}
            {revision === null && item.binding.revisionId !== null && <a href={href({ run: item.binding.runId, revision: item.binding.revisionId, cursor: null })}
              onClick={event => { focusLink(event, 'list'); }}>{message(copy.onlyRevision, { revisionId: <code>{item.binding.revisionId}</code> })}</a>}
          </p>
        </li>)}
      </ul>
      <nav aria-label={artifactCopy.title}>
        {cursor !== null && <a href={href({ cursor: null })} onClick={event => { focusLink(event, 'list'); }}>{artifactCopy.first}</a>}
        {data.page.nextCursor !== null && <a href={href({ cursor: data.page.nextCursor })}
          onClick={event => { focusLink(event, 'list'); }}>{artifactCopy.next}</a>}
      </nav>
    </>}
  </>;
}

export default function Artifacts({ jobId, basePath, session }: { jobId: string; basePath: string; session: BrowserSession | null }) {
  const state = useSession(session);
  const valid = /^[0-9a-f]{32}$/.test(jobId);
  // A tombstone belongs to one authenticated view of one job, matching the Job, Run and history routes.
  const generation = state?.status === 'authenticated' ? state.generation : null;
  const viewKey = generation === null ? null : `${generation}/${jobId}`;
  const [gone, setGone] = useState<{ key: string; message: string } | null>(null);
  const departing = useRef<Element | null>(null);
  const notice = useRef<HTMLParagraphElement>(null);
  const deleted = viewKey !== null && gone?.key === viewKey;
  const route = useRef<HTMLElement>(null);
  const departingFocus = useDepartingFocus(route);
  useLayoutEffect(() => {
    if (!deleted) return;
    const from = departing.current; departing.current = null;
    focusSurvivingNotice(from, notice.current);
  }, [deleted]);
  const title = <h1 id="job-artifacts-title">{copy.title}</h1>;
  if (deleted) return <section aria-labelledby="job-artifacts-title" ref={route}>{title}
    <div class="notice" role="alert"><p ref={notice} tabIndex={-1}>{gone.message}</p>
      <a href={appPath(basePath, '/')}>{jobCopy.returnToJobs}</a></div>
  </section>;
  const markDeleted = (failure: unknown) => {
    if (viewKey === null || gone?.key === viewKey || !isDeletedJob(failure)) return;
    const live = session?.snapshot();
    if (live?.status !== 'authenticated' || live.generation !== generation) return;
    departing.current = departingFocus();
    forgetAttemptCommandForDeletedJob(basePath, jobId);
    setGone({ key: viewKey, message: withApiFailureReference(copy.deleted, failure) });
  };
  return <section aria-labelledby="job-artifacts-title" ref={route}>
    {title}
    {valid ? <>
      <a href={jobPath(basePath, jobId)}>{copy.returnToJob}</a>
      {session && viewKey !== null ? <Catalog key={viewKey} jobId={jobId} basePath={basePath} route={route} onDeleted={markDeleted} />
        : <p>{copy.connect}</p>}
    </> : <p role="alert">{copy.invalidJob}</p>}
  </section>;
}
