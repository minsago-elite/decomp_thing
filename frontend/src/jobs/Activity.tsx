import { activityCopy as copy, activityHistoryCopy, runCopy } from '../copy/attempt';
import { message as displayMessage } from '../shared/messages';
import { PrivateSessionContext, usePrivateTransport } from '../session/PrivateTransport';
import { useContext, useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { useLocation } from 'preact-iso/router';
import { ApiClientError, withApiFailureReference } from '../api/client';
import type { Snapshot, WebEvent } from '../api/generated';
import { ActivityReceiptAge } from './ActivityReceiptAge';
import type { ActivityReceiptTime } from './ActivityReceiptAge';
import { ActivityRow, matchesActivity } from './ActivityRow';
import type { ActivityGroup } from './ActivityRow';
import { useBrowserAvailability } from '../session/useBrowserAvailability';
import { browserCapabilities } from '../shared/browserCapabilities';
import { createUsageDisplay, isContextUsageUpdate } from './usageDisplay';

import { ActivityHistory } from './ActivityHistory';
import { ActivityStages } from './ActivityStages';
import { useIdentityDigests } from './activityCorrelation';
import { activityCategoryLocation, activityCategorySearch, activityWindowLocation, activityWindowLinks,
  type ActivityNavigation } from './activityNavigation';
import { AddressTooLong } from '../shared/addressLength';
import { useTraversalFocus } from '../shared/traversalFocus';
import { appPath, runViewPath } from '../app/paths';
import { isDeletedJob } from '../shared/retainMetadata';
import { jobCopy } from '../copy/job';

const capacity = 200;
type ActivityPosition = { initialized: boolean; cursor: string | null; rows: WebEvent[]; last: WebEvent | null };
type ActivityDisplay = { position: ActivityPosition; receipt: ActivityReceiptTime };

type ActivityProps = {
  jobId: string; runId: string; basePath: string; navigation?: ActivityNavigation;
  /** A confirmed RESOURCE_GONE tombstone (never an ordinary EVENT_GAP) ends the whole routed attempt. */
  onDeleted?: (failure: unknown) => void;
};

/** Retained journal observations are display evidence, never acceptance receipts. */
export function Activity(props: ActivityProps) {
  // Back or Forward between a saved window and live activity swaps the whole panel; this root survives the swap, so
  // focus removed with one panel lands on the first available control or the recovery heading (#495).
  const root = useRef<HTMLDivElement>(null);
  useTraversalFocus(root, props.navigation?.search ?? '',
    () => root.current?.querySelector<HTMLElement>('button:not(:disabled), select:not(:disabled), a[href]')
      ?? root.current?.querySelector<HTMLElement>('[data-activity-recovery-heading]'));
  return <div ref={root}><ActivityPanel {...props} /></div>;
}

function ActivityPanel({ jobId, runId, basePath, navigation, onDeleted }: ActivityProps) {
  let window: ReturnType<typeof activityWindowLocation>;
  try { window = activityWindowLocation(navigation?.search ?? ''); }
  catch (failure: unknown) {
    const live = activityWindowLinks(runViewPath(basePath, jobId, runId, 'activity'), navigation?.search ?? '').live;
    return <section aria-labelledby="activity-history-title">
      <h2 id="activity-history-title" tabIndex={-1} data-activity-recovery-heading>{activityHistoryCopy.title}</h2>
      <p role="alert">{failure instanceof AddressTooLong ? activityHistoryCopy.tooLong : activityHistoryCopy.invalid}</p>
      {live ? <a href={live}>{activityHistoryCopy.fresh}</a> : <p>{activityHistoryCopy.linkTooLong}</p>}
    </section>;
  }
  return window && navigation ? <ActivityHistory jobId={jobId} runId={runId} basePath={basePath} navigation={navigation} window={window} {...(onDeleted ? { onDeleted } : {})} />
    : <LiveActivity jobId={jobId} runId={runId} basePath={basePath} navigation={navigation} {...(onDeleted ? { onDeleted } : {})} />;
}

function LiveActivity({ jobId, runId, basePath, navigation, onDeleted }: {
  jobId: string; runId: string; basePath: string; navigation: ActivityNavigation | undefined; onDeleted?: (failure: unknown) => void;
}) {
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  const session = useContext(PrivateSessionContext);
  const { client, stream } = usePrivateTransport(basePath);
  // Without a readable fetch body the live stream cannot work; poll from the start (#631).
  const [streamingUnavailable] = useState(() => !browserCapabilities().fetchStreaming);
  const fallback = useRef(streamingUnavailable);
  const streamFailures = useRef(0);
  const [periodic, setPeriodic] = useState(streamingUnavailable);
  const availability = useBrowserAvailability();
  const [retry, setRetry] = useState(0);
  const failures = useRef(0);
  const reconcile = useRef(true);
  const [lastRead, setLastRead] = useState<ActivityReceiptTime | null>(null);
  const [following, setFollowing] = useState(false);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [rows, setRows] = useState<WebEvent[]>([]);
  const [error, setError] = useState('');
  const [deleted, setDeleted] = useState(false);
  // On the routed Overview and Activity views the category filter is attempt URL state, replaced in place as it is
  // refined (#495). The task digest input stays in this view only. The router-less embedding keeps both locally.
  const route = useLocation();
  const routedAddress = route.url ? new URL(route.url, window.location.origin) : null;
  const pathname = routedAddress?.pathname;
  const savedCategory = routedAddress ? activityCategoryLocation(routedAddress.search) : null;
  const [localGroup, setLocalGroup] = useState<'all' | ActivityGroup>('all');
  // A category that would make the address too long is refused in place; the filter and address stay as they were.
  const [overflow, setOverflow] = useState<string | null>(null);
  const group = savedCategory ? savedCategory.group : localGroup;
  /** Applies the category, or refuses it in place and returns false so the control shows the applied one again. */
  const setGroup = (next: 'all' | ActivityGroup): boolean => {
    if (!routedAddress) { setLocalGroup(next); return true; }
    // A late change from a view the user already left must not rewrite another address.
    if (window.location.pathname !== routedAddress.pathname) return false;
    const current = window.location.search;
    if (current === routedAddress.search && savedCategory?.group === next && !savedCategory.invalid && !savedCategory.tooLong) {
      setOverflow(null);
      return true;
    }
    let search: string;
    try { search = activityCategorySearch(current, next); }
    catch { setOverflow(current); return false; }
    setOverflow(null);
    if (search !== current) route.route(`${routedAddress.pathname}${search}`, true);
    return true;
  };
  const [taskDigest, setTaskDigest] = useState('');
  const [reset, setReset] = useState(0);
  const pageAfter = useRef<string | null>(null);
  const position = useRef<ActivityPosition>({ initialized: false, cursor: null, rows: [], last: null });
  const binding = useRef({ client, stream, jobId, runId });
  binding.current = { client, stream, jobId, runId };
  const cancelReads = useRef<(() => void) | null>(null);
  const readDeps = [client, stream, jobId, runId, pathname, following, reset, availability.online, availability.visible];
  // Passive cleanup waits for a paint that a hidden tab may never deliver; cancel owned reads at commit (#526).
  useLayoutEffect(() => () => cancelReads.current?.(), readDeps);
  useEffect(() => {
    if (!availability.online || !availability.visible) {
      reconcile.current = true;
      return;
    }
    if (!following) return;
    const controller = new AbortController();
    // Read the live address before settling. Category changes keep the same follower; a saved window owns its own reads.
    const ownsPanel = () => {
      const active = binding.current;
      if (active.client !== client || active.stream !== stream || active.jobId !== jobId || active.runId !== runId
        || (pathname !== undefined && window.location.pathname !== pathname)) return false;
      if (!navigation) return true;
      const search = navigation.currentSearch();
      try { return search !== null && activityWindowLocation(search) === null; }
      catch { return false; }
    };
    const current = () => !controller.signal.aborted && ownsPanel();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const path = `/jobs/${jobId}/runs/${runId}`;
    // Catch up one bounded page before switching to live delivery, including on resume.
    let useStreaming = false;
    let readingStream = false;
    const display = createUsageDisplay<ActivityDisplay, ReturnType<typeof setTimeout>>({
      schedule: callback => setTimeout(callback, 100),
      cancel: handle => clearTimeout(handle),
      isCurrent: value => position.current === value.position && ownsPanel(),
      publish: value => { setRows(value.position.rows); setLastRead(value.receipt); },
    });
    const accept = (items: WebEvent[], cursor: string | null) => {
      const previous = position.current;
      const added: WebEvent[] = [];
      let last = previous.last;
      for (const event of items) {
        if (event.type === 'retention.gap') throw new ApiClientError('http_error', { status: 410, serverCode: 'EVENT_GAP' });
        if (event.jobId !== jobId || event.runId !== runId || event.sequence === null || event.cursor === null) throw new Error('binding');
        const duplicate = [...previous.rows, ...added, ...(previous.last ? [previous.last] : [])].find(row => row.cursor === event.cursor || row.sequence === event.sequence);
        if (duplicate) {
          if (JSON.stringify(duplicate) !== JSON.stringify(event)) throw new Error('conflicting replay');
          continue;
        }
        if (last?.sequence !== null && last?.sequence !== undefined && BigInt(event.sequence) !== BigInt(last.sequence) + 1n) throw new Error('gap');
        added.push(event); last = event;
      }
      const next = [...previous.rows, ...added];
      if (next.length > capacity) throw new Error('capacity');
      // Never regress the acknowledged cursor when a stream replays a retained duplicate.
      const acknowledged = items.length > 0 && added.length === 0 ? previous.cursor : cursor ?? previous.cursor;
      const acceptedPosition = { initialized: true, cursor: acknowledged, rows: next, last };
      position.current = acceptedPosition;
      const recovered = failures.current > 0;
      setRetry(0); failures.current = 0;
      if (recovered) void session?.revalidate();
      display.update({ position: acceptedPosition, receipt: { at: new Date().toISOString(), monotonicMs: performance.now(), wallClockMs: Date.now() } },
        readingStream && added.length > 0 && next.length < capacity && items.length === 1 && items.every(isContextUsageUpdate));
      if (next.length === capacity) { setFollowing(false); return false; }
      return true;
    };
    const poll = async () => {
      if (!current()) return;
      try {
        if (!position.current.initialized || reconcile.current) {
          const { data } = await client.get('snapshot', `${path}/snapshot`, { signal: controller.signal });
          if (!current()) return;
          if (data.run.jobId !== jobId || data.run.runId !== runId) throw new Error('binding');
          setSnapshot(data);
          if (!position.current.initialized) {
            pageAfter.current = data.oldestCursor ?? data.throughCursor;
            position.current = { initialized: true, cursor: data.oldestCursor ?? data.throughCursor, rows: [], last: null };
          }
          reconcile.current = false;
        }
        readingStream = useStreaming && !fallback.current;
        if (readingStream) {
          const started = performance.now();
          const cursor = position.current.cursor;
          for await (const event of stream({ jobId, runId, ...(cursor ? { after: cursor } : {}), signal: controller.signal })) {
            if (!current()) return;
            if (!accept([event], event.cursor)) return;
            streamFailures.current = 0;
          }
          if (!current()) return;
          // The server leases connections for 30 seconds. Brief EOFs may mean unsupported streaming.
          if (performance.now() - started < 15_000) throw new ApiClientError('network_error');
          failures.current = 0; streamFailures.current = 0; setRetry(0);
          reconcile.current = true;
        } else {
          const previous = position.current;
          const query = new URLSearchParams({ transport: 'poll', limit: String(capacity - previous.rows.length) });
          if (previous.cursor) query.set('after', previous.cursor);
          const { data } = await client.get('events', `${path}/events?${query}`, { signal: controller.signal });
          if (!current()) return;
          if (!accept(data.items, data.nextCursor)) return;
          useStreaming = !data.hasMore;
        }
        timer = setTimeout(() => { void poll(); }, 2500);
      } catch (failure: unknown) {
        if (!current()) return;
        const unsupported = readingStream && failure instanceof ApiClientError && ([406, 415, 501].includes(failure.status ?? 0)
          || (failure.status === 429 && failure.serverCode === 'STREAM_LIMIT'));
        if (unsupported) {
          fallback.current = true; setPeriodic(true); readingStream = false;
          void poll();
          return;
        }
        const transient = failure instanceof ApiClientError && (failure.code === 'network_error' || failure.code === 'timeout'
          || failure.status === 502 || failure.status === 503 || failure.status === 504);
        if (transient && readingStream && ++streamFailures.current >= 2) {
          fallback.current = true; setPeriodic(true);
        }
        if (transient && failures.current < 4) {
          failures.current += 1; setRetry(failures.current); reconcile.current = true;
          const delay = 1000 * 2 ** (failures.current - 1) * (0.8 + Math.random() * 0.4);
          timer = setTimeout(() => { void poll(); }, delay);
          return;
        }
        if (transient && failures.current >= 4) void session?.revalidate();
        // A deletion tombstone ends this attempt's activity: drop stale rows and never follow or retry again (#512).
        if (isDeletedJob(failure)) {
          position.current = { initialized: false, cursor: null, rows: [], last: null }; setRows([]); setSnapshot(null); setLastRead(null);
          setDeleted(true); setError(withApiFailureReference(runCopy.thisJobWasDeleted, failure)); setFollowing(false);
          deletedHandler.current?.(failure);
          return;
        }
        if (failure instanceof ApiClientError && (failure.status === 401 || failure.status === 403)) {
          position.current = { initialized: false, cursor: null, rows: [], last: null }; setRows([]); setSnapshot(null); setLastRead(null);
        }
        setError(withApiFailureReference(failure instanceof ApiClientError && failure.status === 401
          ? copy.theLocalSessionExpiredOrIsUnavailableReconnectTheSession
          : failure instanceof ApiClientError && failure.status === 403
          ? copy.activityAccessWasDeniedCheckTheLocalSessionAndServer
          : transient ? copy.activityReconnectAttemptsWereExhaustedDisplayedObservationsMayBeStale
          : failure instanceof ApiClientError && ['EVENT_GAP', 'PROGRESS_GAP'].includes(failure.serverCode ?? '')
          ? copy.retainedHistoryHasAGapReadAFreshHistoryTo
          : copy.activityCouldNotBeVerifiedDisplayedObservationsMayBeStale, failure));
        setFollowing(false);
      }
    };
    const cancel = () => { controller.abort(); clearTimeout(timer); };
    cancelReads.current = cancel;
    void poll();
    return () => {
      if (cancelReads.current === cancel) cancelReads.current = null;
      cancel(); display.close();
    };
  }, readDeps);

  const identities = useIdentityDigests(snapshot?.run ?? null);
  const visible = rows.filter(event => matchesActivity(event, group, taskDigest));
  const through = rows.at(-1)?.cursor;
  const pausedWindow = navigation && !following && pageAfter.current && through && pageAfter.current !== through
    ? activityWindowLinks(runViewPath(basePath, jobId, runId, 'activity'), navigation.search)
      .saved({ after: pageAfter.current, through, event: null }) : undefined;
  return <section aria-labelledby="activity-title">
    <h2 id="activity-title">{copy.retainedActivity}</h2>
    <p>{copy.journalObservationsDoNotEstablishValidationOrAcceptanceMessageText}</p>
    <button type="button" disabled={!!error} onClick={() => {
      if (rows.length === capacity) {
        pageAfter.current = position.current.cursor;
        position.current = { ...position.current, rows: [] }; setRows([]); setFollowing(true);
      } else setFollowing(value => !value);
    }}>
      {rows.length === capacity ? copy.continueActivityOnNextPage : following ? copy.pauseActivity : position.current.initialized ? copy.resumeActivity : copy.followActivity}
    </button>{' '}
    <button type="button" disabled={deleted} onClick={() => {
      pageAfter.current = null;
      position.current = { initialized: false, cursor: null, rows: [], last: null };
      setRows([]); setSnapshot(null); setLastRead(null); setRetry(0); failures.current = 0; streamFailures.current = 0; fallback.current = streamingUnavailable; setPeriodic(streamingUnavailable); reconcile.current = true; setError(''); setReset(value => value + 1); setFollowing(true);
    }}>{copy.readFreshActivityHistory}</button>
    {pausedWindow !== undefined && <p>{pausedWindow === null ? activityHistoryCopy.linkTooLong
      : <a href={pausedWindow}>{activityHistoryCopy.save}</a>}</p>}
    <fieldset class="activity-filters">
      <legend>{copy.filterThisActivityPage}</legend>
      {savedCategory?.invalid && <p role="alert">{copy.savedCategoryInvalid}</p>}
      {savedCategory?.tooLong && <p role="alert">{copy.savedCategoryTooLong}</p>}
      {overflow !== null && overflow === routedAddress?.search && <p role="alert">{copy.categoryAddressTooLong}</p>}
      <label>{copy.observationCategory}<select value={group} onChange={event => {
        // A refused change leaves no state change to re-render, so the control is reset to the applied category here.
        const control = event.currentTarget;
        if (!setGroup(control.value as 'all' | ActivityGroup)) control.value = group;
      }}>
          <option value="all">{copy.allObservations}</option><option value="stages">{copy.stages}</option>
          <option value="messages">{copy.messageMetadata}</option><option value="plans">{copy.planMetadata}</option>
          <option value="usage">{copy.usageAndAgentOutcomes}</option><option value="tools">{copy.toolsAndChanges}</option><option value="other">{copy.otherObservations}</option>
        </select>
      </label>
      <label>{copy.taskDigestContains}<input value={taskDigest} maxLength={64} onInput={event => setTaskDigest(event.currentTarget.value)} />
      </label>
      <button type="button" onClick={() => { if (setGroup('all')) setTaskDigest(''); }}>{copy.clearActivityFilters}</button>
      <p>{copy.filtersApplyOnlyToTheCurrentPageAndDoNot}</p>
    </fieldset>
    <p role="status">{displayMessage(copy.deliveryStatus, {
      status: !following ? copy.paused : !availability.online ? copy.offline : !availability.visible ? copy.background
        : retry > 0 ? displayMessage(copy.reconnecting, { retry }) : copy.following,
      fallback: periodic && following ? copy.periodic : '', visible: visible.length, retained: rows.length, capacity,
    })}</p>
    <p>{displayMessage(copy.receipt, { receipt: lastRead ? <ActivityReceiptAge receipt={lastRead} visible={availability.visible} /> : copy.noPage })}</p>
    {error && <p role="alert">{error}</p>}
    {deleted && <p><a href={appPath(basePath, '/')}>{jobCopy.returnToJobs}</a></p>}
    {rows.length === capacity && <p>{copy.displayLimitReachedContinueActivityOnTheNextPageTo}</p>}
    {snapshot && <>
      <p>{displayMessage(copy.snapshot, { state: snapshot.run.state, acceptance: snapshot.run.acceptance })}</p>
      {snapshot.progress ? <p>{displayMessage(copy.journal, { boundary: snapshot.progress.nextSequence, queue: snapshot.progress.queueDropped, history: snapshot.progress.historyDropped, retained: snapshot.progress.retainedEventCount })}</p>
        : <p>{copy.omissionCountsWereNotSuppliedACompleteHistoryCannotBe}</p>}
    </>}
    <ActivityStages run={snapshot?.run ?? null} events={rows} onSelectTask={setTaskDigest} />
    {rows.length > 0 && visible.length === 0 && <p>{copy.noMatchingObservationsOnThisPageOtherRetainedPagesHave}</p>}
    <ol aria-label={copy.activityObservations}>
      {visible.map(event => <ActivityRow key={event.cursor!} event={event} basePath={basePath} identities={identities} onSelectTask={setTaskDigest} />)}
    </ol>
  </section>;
}
