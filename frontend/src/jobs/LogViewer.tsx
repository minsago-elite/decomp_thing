import { useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import { useLocation } from 'preact-iso/router';
import { logCopy as copy } from '../copy/logs';
import { message as displayMessage, textMessage } from '../shared/messages';
import { usePrivateTransport } from '../session/PrivateTransport';
import { useBrowserAvailability } from '../session/useBrowserAvailability';
import { ApiClientError, withApiFailureReference } from '../api/client';
import { apiPath } from '../app/paths';
import { formatExactTimestamp } from './metadataFormat';
import { isDeletedJob } from '../shared/retainMetadata';
import { LOG_BUFFER_LINES, LOG_PAGE_LINES, lastLine, mergeLogRange, visibleWindow, type AvailableLog, type LogBuffer } from './logBuffer';
import { logLocation, logRouteSearch, samePosition, type LogPosition } from './logNavigation';
import { AddressTooLong } from '../shared/addressLength';
import { listenForEntryTraversal, TraversalCapture } from '../shared/traversalCapture';
import { useTraversalFocus } from '../shared/traversalFocus';

/** Fixed row geometry lets the viewport render only visible rows of a large buffer. */
export const LOG_ROW_PX = 20;
export const LOG_VIEWPORT_PX = 480;
const FOLLOW_INTERVAL_MS = 3000;

type Status = { state: 'loading' | 'ready' | 'missing' | 'error' } | { state: 'oversized'; limit: string };
type Follow = 'off' | 'on' | 'scrolled';
const terminal = new Set(['completed', 'failed', 'cancelled', 'interrupted']);
/** Why a saved position is not shown: other bytes now, or a line that this recording does not have. */
type SavedIssue = { kind: 'changed'; saved: string; current: string } | { kind: 'position'; line: bigint };
const positionKey = (position: LogPosition | null) => position === null ? 'newest' : `${position.sourceSha256}/${position.line}`;

function Time({ value }: { value: string | null }) {
  return value ? <time dateTime={value} title={value}>{formatExactTimestamp(value)}</time> : <>{copy.notRecorded}</>;
}

/**
 * Bounded build-log reader. Every line is a text node: escapes arrive pre-rendered from the
 * server, nothing is parsed as markup or terminal control. Leaving the view aborts reads, stops
 * the follow timer and drops the buffer.
 */
export function LogViewer({ jobId, runId, basePath, onDeleted }: { jobId: string; runId: string; basePath: string; onDeleted?: (failure: unknown) => void }) {
  const { client } = usePrivateTransport(basePath);
  // The latest route handler, so a long-lived read callback never reports a tombstone to a superseded view (#512).
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  const availability = useBrowserAvailability();
  const [loadedBuffer, setBuffer] = useState<LogBuffer | null>(null);
  const [status, setStatus] = useState<Status>({ state: 'loading' });
  const loading = useRef(false); loading.current = status.state === 'loading';
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [follow, setFollow] = useState<Follow>('off');
  const [scrollTop, setScrollTop] = useState(0);
  const [find, setFind] = useState('');
  const [query, setQuery] = useState('');
  const [searchObservation, setSearchObservation] = useState<{ sourceSha256: string; result: AvailableLog['search'] } | null>(null);
  const viewport = useRef<HTMLDivElement>(null);
  const requests = useRef(new Set<AbortController>());
  const generation = useRef(0);
  const bufferRef = useRef<LogBuffer | null>(null);
  const pendingScroll = useRef<'end' | bigint | null>(null);
  const mounted = useRef(true);
  // Generation of the deliberate recovery read (Check again or Retry) in flight. It owns that read until it settles or
  // another intent supersedes it; the ref ignores same-turn repeat activations before any render.
  const recovery = useRef<number | null>(null);
  const [recovering, setRecovering] = useState(false);
  const focusedRecoveryGeneration = useRef<number | null>(null);
  // Each recovery control stays mounted (aria-disabled) while its read runs, so keyboard position survives the wait.
  const checkButton = useRef<HTMLButtonElement>(null);
  const retryButton = useRef<HTMLButtonElement>(null);
  const oversizedNotice = useRef<HTMLParagraphElement>(null);
  const [attemptState, setAttemptState] = useState<string | null>(null);
  // In the routed workbench a deliberately opened log position is attempt URL state (#495): the recording's digest
  // and one line, never log text or search input. Back, Forward and reload read that exact recording again.
  const route = useLocation();
  const address = route.url ? new URL(route.url, window.location.origin) : null;
  const captures = useContext(TraversalCapture);
  const renderedSearch = useRef(address?.search); renderedSearch.current = address?.search;
  const routePath = useRef(address?.pathname ?? null);
  let saved: LogPosition | null = null, savedInvalid = false, savedTooLong = false;
  if (address) {
    try { saved = logLocation(address.search); }
    catch (failure: unknown) { if (failure instanceof AddressTooLong) savedTooLong = true; else savedInvalid = true; }
  }
  const [savedIssue, setSavedIssue] = useState<SavedIssue | null>(null);
  // A position the address has no room for is refused before it is opened, with an explanation.
  const [overflow, setOverflow] = useState<string | null>(null);
  // A line beyond the server's nine-digit range can never be read, so it is refused with that reason.
  const [unaddressable, setUnaddressable] = useState<bigint | null>(null);
  // The address whose position this view already shows, so its own pushes do not read again.
  const [traversal, setTraversal] = useState(0);
  const installed = useRef<{ key: string; read: unknown; traversal: number } | null>(null);
  const section = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  // Each completed follow read schedules the next one, including consecutive missing responses.
  const [followTick, setFollowTick] = useState(0);
  const followRef = useRef<Follow>('off');
  followRef.current = follow;

  // Every read belongs to one user intent. Aborting alone is insufficient if a transport has
  // already completed: the generation also guards every state/scroll publication.
  const cancelReads = useCallback(() => {
    generation.current += 1;
    for (const controller of requests.current) controller.abort();
    requests.current.clear();
    pendingScroll.current = null;
    if (recovery.current !== null) { recovery.current = null; setRecovering(false); }
  }, []);
  const pause = (value: Follow = 'off') => {
    cancelReads();
    followRef.current = value;
    setFollow(value);
  };

  // Bound below, once the address helpers exist; read() calls it for every window it accepts.
  const accepted = useRef<(data: AvailableLog) => void>(() => undefined);
  const read = useCallback(async (parameters: Record<string, string>, keep: 'start' | 'end' | 'replace',
    scroll?: () => 'end' | bigint | null, intent: { follow?: boolean; sourceSha256?: string; exact?: boolean;
      /** Decides from the response, before anything is applied, whether this range may replace the window. */
      accept?: (data: AvailableLog) => boolean;
      /** An explicit newest selection owns its history push for any verified tail response. */
      selectNewest?: () => void } = {}): Promise<AvailableLog | null> => {
    cancelReads();
    const ownGeneration = generation.current;
    const previousSource = bufferRef.current?.sourceSha256;
    const controller = new AbortController();
    requests.current.add(controller);
    // A read belongs to the address it started at. Back, Forward or any navigation supersedes it before the restored
    // entry's own read starts, so a late response is never applied or published under another entry.
    const address = window.location.pathname + window.location.search;
    const entryKey = window.navigation?.currentEntry?.key;
    const current = () => !controller.signal.aborted && mounted.current && generation.current === ownGeneration
      && window.location.pathname + window.location.search === address && window.navigation?.currentEntry?.key === entryKey;
    const fetchRange = async (selection: Record<string, string>) => {
      const { data } = await client.get('logRange', `/jobs/${jobId}/runs/${runId}/logs/build?${new URLSearchParams(selection)}`, { signal: controller.signal });
      if (!current()) return null;
      if (data.jobId !== jobId || data.runId !== runId) throw new ApiClientError('invalid_response');
      return data;
    };
    try {
      let data = await fetchRange(parameters);
      if (!data || !current()) return null;
      // A refused range leaves the window, find and scroll exactly as they were.
      if (intent.accept && data.state === 'available' && !intent.accept(data)) return null;
      setSavedIssue(null);
      if (intent.exact && data.state === 'available' && data.sourceSha256 !== intent.sourceSha256) {
        // A saved position belongs to its recording; other bytes are reported and never shown in its place.
        setError(''); setAttemptState(data.attempt.state); setSearchObservation(null);
        bufferRef.current = null; setBuffer(null); setNotice('');
        setSavedIssue({ kind: 'changed', saved: intent.sourceSha256 ?? '', current: data.sourceSha256 });
        setStatus({ state: 'ready' });
        return null;
      }
      const changedSelection = !intent.exact && data.state === 'available' && (
        (intent.follow && previousSource !== undefined && data.sourceSha256 !== previousSource) ||
        (intent.sourceSha256 !== undefined && data.sourceSha256 !== intent.sourceSha256));
      if (changedSelection) {
        // An append cursor (or a searched line number) belongs to the old recording. Even an
        // empty/terminal replacement must load its diagnostics before ending the follow loop.
        data = await fetchRange({ tail: 'true', limit: '200' });
        if (!data || !current()) return null;
      }
      setError('');
      setAttemptState(data.attempt.state);
      if (data.state !== 'available') {
        setSearchObservation(null);
        bufferRef.current = null; setBuffer(null);
        setStatus(data.state === 'oversized' ? { state: 'oversized', limit: data.maximumBytes } : { state: 'missing' });
        intent.selectNewest?.();
        return null;
      }
      if (previousSource !== data.sourceSha256) setSearchObservation(null);
      if (parameters.search && !changedSelection) setSearchObservation({ sourceSha256: data.sourceSha256, result: data.search });
      // An explicit jump replaces the window, so eviction can never discard its target.
      const merged = mergeLogRange(keep === 'replace' ? null : bufferRef.current, data, keep === 'replace' ? 'start' : keep);
      if (changedSelection) pendingScroll.current = 'end';
      else if (scroll) pendingScroll.current = scroll();
      bufferRef.current = merged.buffer; setBuffer(merged.buffer);
      if (intent.selectNewest) intent.selectNewest();
      else accepted.current(data);
      // Only a different digest is a different recording; a jump also discards the window.
      const recordingChanged = previousSource !== undefined && previousSource !== data.sourceSha256;
      setNotice(recordingChanged ? copy.replaced : merged.released > 0 ? textMessage(copy.released, { count: merged.released }) : '');
      setStatus({ state: 'ready' });
      return data;
    } catch (failure: unknown) {
      if (!current()) return null;
      if (isDeletedJob(failure) && deletedHandler.current) { cancelReads(); followRef.current = 'off'; setFollow('off'); deletedHandler.current(failure); return null; }
      setError(withApiFailureReference(failure instanceof ApiClientError && failure.status === 401 ? copy.session : copy.failed, failure));
      followRef.current = 'off'; setFollow('off');
      if (!bufferRef.current) setStatus({ state: 'error' });
      return null;
    } finally {
      requests.current.delete(controller);
      // Recovery controls stay mounted during their read. Claim focus only if the reader still has one focused just
      // before the result replaces it. This runs before that commit, so a browser blur dispatched while removing the
      // control cannot mislead it, and a deliberate blur or move during the wait is respected.
      const active = document.activeElement;
      if (current() && active !== null && (active === checkButton.current || active === retryButton.current)) {
        focusedRecoveryGeneration.current = ownGeneration;
      }
      if (recovery.current === ownGeneration) { recovery.current = null; if (mounted.current) setRecovering(false); }
    }
  }, [client, jobId, runId, cancelReads]);

  useEffect(() => {
    mounted.current = true;
    const active = requests.current;
    // A traversal ends every outstanding read at once, before the restored entry renders or reads.
    const onTraversal = () => {
      // An identical entry can reuse the displayed window and its focused controls. If the
      // entry was still loading, restart its read even when the URL did not change.
      const needsRead = loading.current || (requests.current.size > 0 && !bufferRef.current);
      cancelReads();
      if (renderedSearch.current !== undefined && renderedSearch.current !== window.location.search) {
        followRef.current = 'off'; setFollow('off'); setFind('');
      }
      if (needsRead) setTraversal(value => value + 1);
    };
    const unsubscribe = listenForEntryTraversal(captures, onTraversal);
    return () => {
      unsubscribe();
      mounted.current = false;
      installed.current = null;
      for (const controller of active) controller.abort();
      active.clear();
      // Release the loaded lines with the view; nothing is cached across routes.
      bufferRef.current = null;
    };
  }, [captures, read]);

  /** Read a saved position from its exact recording, then check that the line is one this recording has. */
  const restore = useCallback((position: LogPosition) => {
    // As for a search-result jump, the in-page find is cleared: a filtered window could hide the saved line, and its
    // scroll position counts every loaded line.
    pause(); setFind('');
    const from = position.line > 10n ? position.line - 10n : 1n;
    void read({ fromLine: String(from), limit: String(LOG_PAGE_LINES) }, 'replace', () => position.line,
      { sourceSha256: position.sourceSha256, exact: true }).then(data => {
      const loaded = bufferRef.current;
      if (!data || !loaded || !mounted.current) return;
      if (loaded.firstLine > position.line || lastLine(loaded) < position.line) {
        bufferRef.current = null; setBuffer(null); setNotice(''); setSavedIssue({ kind: 'position', line: position.line });
      }
    });
  }, [read]);
  const newest = useCallback((keep: 'end' | 'replace', selectNewest?: () => void) =>
    read({ tail: 'true', limit: '200' }, keep, () => 'end', selectNewest ? { selectNewest } : {}), [read]);
  // Opening the view, and Back, Forward or reload to another saved position, reads what that address names.
  const savedKey = savedInvalid || savedTooLong ? 'newest' : positionKey(saved);
  useEffect(() => {
    if (installed.current?.key === savedKey && installed.current.read === read && installed.current.traversal === traversal) return;
    const first = installed.current === null;
    installed.current = { key: savedKey, read, traversal };
    if (!first) {
      // The previous entry's lines never stand under the restored address: a failed restoration shows its error and
      // Retry, not unrelated lines. Recovery reads keep their own controls and do not pass through here.
      cancelReads(); bufferRef.current = null; setBuffer(null); setNotice(''); setError(''); setSavedIssue(null);
      setStatus({ state: 'loading' });
    }
    if (saved) restore(saved);
    else void newest('end');
  }, [savedKey, read, traversal]);
  /** Whether the address can hold `next`: 'fits', no 'room', or a line outside the server's 'range'. */
  const placement = (next: LogPosition | null): 'fits' | 'room' | 'range' => {
    if (!route.url) return 'fits';
    try { logRouteSearch(window.location.search, next); return 'fits'; }
    catch (failure: unknown) { return failure instanceof AddressTooLong ? 'room' : 'range'; }
  };
  const roomFor = (next: LogPosition) => placement(next) === 'fits';
  /** Whether `next` can be saved; one that cannot is refused, with its reason, before any lines are opened. */
  const fits = (next: LogPosition) => {
    const result = placement(next);
    setUnaddressable(result === 'range' ? next.line : null);
    if (result === 'room') setOverflow(window.location.search);
    return result === 'fits';
  };
  /** Record a deliberate position in the address; Back then returns to the position it replaced. */
  const publish = (next: LogPosition | null, replace = false) => {
    if (!route.url) return true;
    if (!mounted.current || window.location.pathname !== routePath.current) return false;
    const current = window.location.search;
    let present: LogPosition | null = null, malformed = false;
    try { present = logLocation(current); } catch { replace = true; malformed = true; }
    // Malformed log keys are never the same position: they are removed, with every other query key kept.
    if (!malformed && samePosition(present, next) && installed.current) return true;
    let search: string;
    try { search = logRouteSearch(current, next); } catch { setOverflow(current); return false; }
    setOverflow(null);
    installed.current = { key: positionKey(next), read, traversal };
    if (search !== current) route.route(`${routePath.current}${search}`, replace);
    return true;
  };
  /**
   * A deliberate read that now shows another recording than the saved position names leaves that position unable to
   * describe the displayed lines, so it is removed in place; reloading then shows these lines, not a mismatch.
   */
  const forgetReplacedPosition = (data: AvailableLog) => {
    if (!route.url || !mounted.current || window.location.pathname !== routePath.current) return;
    let present: LogPosition | null;
    try { present = logLocation(window.location.search); } catch { return; }
    if (present && present.sourceSha256 !== data.sourceSha256) publish(null, true);
  };
  accepted.current = forgetReplacedPosition;

  const ended = attemptState !== null && terminal.has(attemptState);
  // A terminal attempt can still have pages after the reader's current window. Keep
  // following until the recorded tail has been fetched; terminal only means no more
  // lines will be produced, not that this client already has them.
  // A history traversal renders before the effect starts its read. Hide the departing window on that first render.
  const buffer = installed.current?.key === savedKey ? loadedBuffer : null;
  const caughtUp = !buffer || lastLine(buffer) >= buffer.totalLines;
  const finished = ended && (status.state !== 'ready' || caughtUp);
  useEffect(() => {
    // A missing log is followed too: the build publishes it only when it finishes.
    if (follow !== 'on' || !availability.visible || !availability.online || (status.state !== 'ready' && status.state !== 'missing') || finished) return;
    let timer: ReturnType<typeof setTimeout> | undefined = setTimeout(() => {
      timer = undefined;
      // Background following must never supersede an in-flight deliberate navigation/search.
      if (requests.current.size > 0) { setFollowTick(value => value + 1); return; }
      const current = bufferRef.current;
      void read(current ? { fromLine: String(lastLine(current) + 1n), limit: String(LOG_PAGE_LINES) } : { tail: 'true', limit: '200' }, 'end',
        () => followRef.current === 'on' ? 'end' : null, { follow: true }).then(() => { if (mounted.current) setFollowTick(value => value + 1); });
    }, FOLLOW_INTERVAL_MS);
    return () => { if (timer !== undefined) clearTimeout(timer); };
  }, [follow, availability.visible, availability.online, status.state, finished, followTick, read]);

  const lines = buffer?.lines ?? [];
  const displayed = find ? lines.filter(line => line.text.includes(find)) : lines;
  useLayoutEffect(() => {
    const element = viewport.current;
    const target = pendingScroll.current;
    if (!element || target === null || !buffer) return;
    pendingScroll.current = null;
    const index = target === 'end' ? displayed.length : Number(target - buffer.firstLine);
    element.scrollTop = Math.max(0, index * LOG_ROW_PX - (target === 'end' ? LOG_VIEWPORT_PX : 0));
    setScrollTop(element.scrollTop);
  });

  // Restore keyboard focus when the recovery read commits, including immediate settlements.
  useLayoutEffect(() => {
    if (focusedRecoveryGeneration.current === null || status.state === 'loading') return;
    const ownsRead = focusedRecoveryGeneration.current === generation.current;
    focusedRecoveryGeneration.current = null;
    const active = document.activeElement;
    if (!ownsRead || (active !== null && active !== document.body)) return;
    const target = viewport.current ?? checkButton.current ?? oversizedNotice.current ?? retryButton.current;
    target?.focus();
  }, [status]);

  const onScroll = () => {
    const element = viewport.current;
    if (!element) return;
    setScrollTop(element.scrollTop);
    // Auto-follow stops as soon as the reader moves away from the newest lines.
    const fromEnd = displayed.length * LOG_ROW_PX - (element.scrollTop + LOG_VIEWPORT_PX);
    if (follow === 'on' && fromEnd > LOG_ROW_PX) {
      pause('scrolled');
    }
  };
  const goToLine = (line: bigint) => {
    if (!searchObservation || searchObservation.sourceSha256 !== bufferRef.current?.sourceSha256) return;
    // Refuse before reading: the displayed window, find and scroll stay as they are under the unchanged address.
    if (!fits({ sourceSha256: searchObservation.sourceSha256, line })) return;
    pause(); setFind('');
    // Little leading context: even maximal lines keep the target inside one byte-budgeted response.
    const from = line > 10n ? line - 10n : 1n;
    const sourceSha256 = searchObservation.sourceSha256;
    void read({ fromLine: String(from), limit: String(LOG_PAGE_LINES) }, 'replace', () => line, { sourceSha256 }).then(data => {
      // Only the searched recording's line is saved; a changed recording already reported its replacement.
      if (data?.sourceSha256 === sourceSha256) publish({ sourceSha256, line });
    });
  };

  const search = searchObservation?.sourceSha256 === buffer?.sourceSha256 ? searchObservation?.result : null;
  const rows = visibleWindow(scrollTop, LOG_VIEWPORT_PX, LOG_ROW_PX, displayed.length);
  const meta = buffer?.meta;
  // One deliberate recovery read per activation: a repeat while it is held neither starts nor supersedes a read.
  const recover = (before?: () => void) => {
    if (recovery.current !== null) return;
    before?.();
    // A saved position is checked again from its own recording; otherwise the newest lines are read.
    if (saved) restore(saved); else void newest('end');
    recovery.current = generation.current;
    setRecovering(true);
  };
  // Back or Forward that removes the focused control lands on the log lines, or the surviving recovery control.
  // The check waits until the restored address has been read, since that read can disable or replace controls.
  useTraversalFocus(section, address?.search ?? '', () => viewport.current ?? checkButton.current ?? retryButton.current ?? heading.current,
    installed.current?.key === savedKey && requests.current.size === 0);
  return <section aria-labelledby="log-title" aria-busy={status.state === 'loading' || recovering} ref={section}>
    <h2 id="log-title" ref={heading} tabIndex={-1}>{copy.title}</h2>
    <p>{displayMessage(copy.boundary, { policy: <code>{copy.redactionPolicy}</code> })}</p>
    {savedInvalid && <p role="alert">{copy.savedInvalid}</p>}
    {savedTooLong && <p role="alert">{copy.savedTooLong}</p>}
    {overflow !== null && overflow === address?.search && <p role="alert">{copy.addressTooLong}</p>}
    {unaddressable !== null && <p role="alert">{displayMessage(copy.unaddressable, { line: unaddressable.toString() })}</p>}
    {saved && (status.state === 'missing' || status.state === 'oversized') && <p role="alert">{copy.savedUnavailable}</p>}
    {savedIssue && <div class="notice" role="alert">
      <p>{savedIssue.kind === 'changed'
        ? displayMessage(copy.savedChanged, { saved: <code>{savedIssue.saved}</code>, current: <code>{savedIssue.current}</code> })
        : displayMessage(copy.savedPosition, { line: savedIssue.line.toString() })}</p>
      <button type="button" onClick={() => { if (publish(null, true)) void newest('replace'); }}>{copy.openNewest}</button>
    </div>}
    {status.state === 'loading' && <p role="status">{copy.loading}</p>}
    {status.state === 'missing' && <>
      <p role="status">{copy.missing}</p>
      <div class="job-actions">
        <button type="button" ref={checkButton} aria-disabled={recovering || undefined} onClick={() => { recover(); }}>{copy.checkAgain}</button>
        {!finished && <button type="button" onClick={() => {
          // Following waits for the newest recording, which a saved position from another recording must not name.
          if (follow !== 'on' && !publish(null, true)) return;
          pause(follow === 'on' ? 'off' : 'on');
        }}>{follow === 'on' ? copy.pause : copy.follow}</button>}
      </div>
      {recovering && <p role="status">{copy.loading}</p>}
      {follow === 'on' && !finished && <p>{copy.waitingForLog}</p>}
    </>}
    {status.state === 'oversized' && <p role="status" tabIndex={-1} ref={oversizedNotice}>{displayMessage(copy.oversized, { limit: status.limit })}</p>}
    {error && <p role="alert">{error}</p>}
    {(status.state === 'error' || (status.state === 'loading' && recovering)) && <div key="retry" class="job-actions">
      {/* A failure leaves this action in place and never replays; while its read runs it stays mounted and focusable.
          The key keeps this one element across the loading/error status siblings that appear and disappear around it. */}
      <button type="button" ref={retryButton} aria-disabled={recovering || undefined} onClick={() => {
        recover(() => { setError(''); setStatus({ state: 'loading' }); });
      }}>{copy.retry}</button>
    </div>}
    {buffer && meta && <>
      <p>{displayMessage(copy.attempt, { run: <code>{meta.runId}</code>, state: meta.attempt.state, started: <Time value={meta.attempt.startedAt} />, ended: <Time value={meta.attempt.endedAt} /> })}</p>
      <p>{displayMessage(copy.provenance, { sha: <code>{meta.sourceSha256}</code>, bytes: meta.totalBytes, lines: meta.totalLines, redacted: meta.redactedLines, read: <Time value={meta.readAt} /> })}</p>
      {buffer.totalLines === 0n ? <p>{copy.empty}</p> : <p>{displayMessage(copy.retained, { first: buffer.firstLine.toString(), last: lastLine(buffer).toString(), total: buffer.totalLines.toString(), capacity: LOG_BUFFER_LINES })}</p>}
      {buffer.firstLine > 1n && <p>{copy.earlierHidden}</p>}
      {lastLine(buffer) < buffer.totalLines && <p>{copy.laterHidden}</p>}
      {meta.range.byteLimited && <p>{copy.byteLimited}</p>}
      {notice && <p role="status">{notice}</p>}
      <div class="job-actions">
        <button type="button" disabled={buffer.firstLine <= 1n} onClick={() => {
          const sourceSha256 = buffer.sourceSha256;
          // The earlier page ends just before this window and starts no earlier than one page before it, or later when
          // its byte budget ends it sooner. Its lowest possible first line has the fewest digits: if even that has no
          // room, nothing is read. If the highest possible one has room, every outcome fits; otherwise the returned
          // first line decides, before the window changes.
          const lowest = buffer.firstLine > BigInt(LOG_PAGE_LINES) ? buffer.firstLine - BigInt(LOG_PAGE_LINES) : 1n;
          if (!fits({ sourceSha256, line: lowest })) return;
          const certain = roomFor({ sourceSha256, line: buffer.firstLine - 1n });
          if (certain) pause();
          // The server fills this page backward from the line before the window, so it is always adjacent.
          void read({ beforeLine: String(buffer.firstLine), limit: String(LOG_PAGE_LINES) }, 'start', undefined, certain ? {}
            : { accept: data => {
              if (!fits({ sourceSha256, line: BigInt(data.range.firstLine) })) return false;
              // Pause once the position fits, keeping the accepted read alive to install its range.
              followRef.current = 'off'; setFollow('off');
              return true;
            } }).then(data => {
            // The opened earlier range is saved by its first line, so Back returns to the range it replaced.
            const loaded = bufferRef.current;
            if (data?.sourceSha256 === sourceSha256 && loaded?.sourceSha256 === sourceSha256) publish({ sourceSha256, line: BigInt(data.range.firstLine) });
          });
        }}>{copy.loadEarlier}</button>
        <button type="button" disabled={lastLine(buffer) >= buffer.totalLines} onClick={() => {
          void read({ fromLine: String(lastLine(buffer) + 1n), limit: String(LOG_PAGE_LINES) }, 'end');
        }}>{copy.loadLater}</button>
        <button type="button" onClick={() => {
          if (savedTooLong && placement(null) === 'room') { setOverflow(window.location.search); return; }
          void newest('end', () => publish(null));
        }}>{copy.newest}</button>
        {!finished && <button type="button" onClick={() => {
          if (follow === 'on') { pause(); return; }
          // Following moves to the newest lines; the entry no longer names a saved position.
          if (publish(null, true)) { pause('on'); pendingScroll.current = 'end'; setFind(''); }
        }}>{follow === 'on' ? copy.pause : follow === 'scrolled' ? copy.resume : copy.follow}</button>}
        <a class="button-link" href={apiPath(basePath, `/jobs/${jobId}/runs/${runId}/logs/build/content`)} download={`build-${runId}.log`}>{copy.download}</a>
      </div>
      <p role="status">{finished || (ended && follow !== 'on') ? copy.ended : follow === 'scrolled' ? copy.pausedScrolled : follow === 'off' ? copy.paused
        : !availability.visible || !availability.online ? copy.hidden : copy.following}</p>
      <div class="log-search">
        <label>{copy.find}<input value={find} maxLength={128} onInput={event => {
          pause(follow === 'on' ? 'scrolled' : follow);
          // Filtering changes row indices; the previous scroll position may be past every match.
          pendingScroll.current = buffer.firstLine;
          setFind(event.currentTarget.value);
        }} /></label>
        {lines.length > 0 && <p>{find ? displayMessage(copy.findScope, { count: displayed.length, first: buffer.firstLine.toString(), last: lastLine(buffer).toString() }) : copy.findEmpty}</p>}
        <form onSubmit={event => {
          event.preventDefault();
          if (!query) return;
          void read({ fromLine: String(buffer.firstLine), limit: '1', search: query }, 'start', undefined, { sourceSha256: buffer.sourceSha256 });
        }}>
          <label>{copy.search}<input value={query} maxLength={128} onInput={event => setQuery(event.currentTarget.value)} /></label>{' '}
          <button type="submit" disabled={!query}>{copy.search}</button>
        </form>
        {search && <>
          <p role="status">{search.matchCount === '0' ? displayMessage(copy.searchNone, { query: search.query })
            : displayMessage(copy.searchScope, { query: search.query, count: search.matchCount, truncated: search.matchesTruncated ? copy.searchTruncated : '' })}</p>
          {search.matches.length > 0 && <ul class="log-matches">
            {search.matches.map(line => <li key={line}><button type="button" onClick={() => goToLine(BigInt(line))}>{textMessage(copy.goTo, { line })}</button></li>)}
          </ul>}
        </>}
      </div>
      <div ref={viewport} class="log-viewport" role="region" aria-label={copy.lines} tabIndex={0}
        style={{ height: `${LOG_VIEWPORT_PX}px` }} onScroll={onScroll}>
        <div style={{ height: `${displayed.length * LOG_ROW_PX}px`, paddingTop: `${rows.start * LOG_ROW_PX}px`, boxSizing: 'border-box' }}>
          {displayed.slice(rows.start, rows.end).map(line => <div key={line.number} class="log-row" style={{ height: `${LOG_ROW_PX}px` }}>
            <span class="log-number">{line.number}</span>
            <span class="log-text">{line.text}</span>
            {line.truncated && <span class="log-flag">{copy.truncated}</span>}
            {line.replacedInvalidText && <span class="log-flag">{copy.replacedText}</span>}
            {line.redacted && <span class="log-flag">{copy.redacted}</span>}
          </div>)}
        </div>
      </div>
    </>}
  </section>;
}
