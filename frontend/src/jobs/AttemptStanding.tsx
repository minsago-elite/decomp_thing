import { attemptStandingCopy as copy } from '../copy/attempt';
import { message as displayMessage, textMessage } from '../shared/messages';
import { usePrivateTransport } from '../session/PrivateTransport';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import type { Job, Run } from '../api/generated';
import { withApiFailureReference } from '../api/errors';
import { jobPath, runPath } from '../app/paths';
import { isDeletedJob, metadataFailureKind } from '../shared/retainMetadata';
import { receive } from '../shared/receiptTime';
import type { Received } from '../shared/receiptTime';
import { MetadataReceipt } from '../shared/MetadataReceipt';
import { restoreSettledFocus } from '../shared/departingFocus';

/**
 * How one attempt record relates to the revision the job names as accepted. Revision IDs are content addressed
 * (`source_<sha256>`), so equal IDs mean equal sources, not the same attempt; the job record never names the attempt its
 * acceptance refers to, so no outcome attributes it to this attempt.
 */
export type AcceptanceStanding =
  /** The job names no accepted revision and this attempt records no acceptance. */
  | 'none'
  /**
   * This attempt records acceptance, but the job names no accepted revision. Recording acceptance updates the job record
   * atomically and nothing clears it, so the records disagree.
   */
  | 'unrecorded'
  /** This attempt recorded acceptance of the revision the job names as accepted. */
  | 'same-recorded'
  /** This attempt's result revision is the accepted revision, but this attempt record shows no acceptance of it. */
  | 'same-unrecorded'
  /** This earlier attempt recorded acceptance of another revision; the job now names a different one. */
  | 'superseded'
  /**
   * The latest attempt records acceptance of a revision the job does not name. Only the latest completed attempt can record
   * acceptance and it updates the job record with it, so nothing could have superseded it: the records disagree.
   */
  | 'disagreement-latest'
  /** The attempt records acceptance but no result revision, which a recorded acceptance always has: the records disagree. */
  | 'disagreement-no-result'
  /** A final attempt record with another or no result revision: the acceptance belongs to another attempt. */
  | 'other'
  /** The attempt record had no final result when read, so it cannot say who recorded the job's acceptance. */
  | 'unattributed';

export type AttemptStandingFacts =
  | { position: 'latest' | 'earlier'; latestRunId: string; acceptance: AcceptanceStanding; acceptedRevisionId: string | null }
  /** A job that lists no latest attempt cannot be compared with an attempt that exists. */
  | { position: 'unbound' };

const FINAL = new Set<Run['state']>(['completed', 'failed', 'cancelled', 'interrupted']);

/**
 * Compare one attempt observation with one later job observation (#502). Revision identity and the attempt's own recorded
 * acceptance are separate facts. Only a final attempt record can rule itself out as the source of the job's acceptance.
 */
export function attemptStanding(job: Pick<Job, 'latestRunId' | 'acceptedRevisionId'>,
  run: Pick<Run, 'runId' | 'state' | 'acceptance' | 'resultRevisionId'>): AttemptStandingFacts {
  if (job.latestRunId === null) return { position: 'unbound' };
  const accepted = job.acceptedRevisionId, ownAcceptance = run.acceptance === 'accepted';
  const acceptance: AcceptanceStanding = accepted === null ? (ownAcceptance ? 'unrecorded' : 'none')
    : run.resultRevisionId === accepted ? (ownAcceptance ? 'same-recorded' : 'same-unrecorded')
      : ownAcceptance ? (run.resultRevisionId === null ? 'disagreement-no-result' : job.latestRunId === run.runId ? 'disagreement-latest' : 'superseded')
        : FINAL.has(run.state) ? 'other' : 'unattributed';
  return { position: job.latestRunId === run.runId ? 'latest' : 'earlier', latestRunId: job.latestRunId, acceptance, acceptedRevisionId: accepted };
}

type Compared = Extract<AttemptStandingFacts, { position: 'latest' | 'earlier' }>;

const acceptanceSummary = {
  none: copy.summaryNone, unrecorded: copy.summaryUnrecorded, 'same-recorded': copy.summarySameRecorded,
  'same-unrecorded': copy.summarySameUnrecorded, superseded: copy.summarySuperseded, other: copy.summaryOther,
  unattributed: copy.summaryUnattributed, 'disagreement-latest': copy.summaryDisagreement, 'disagreement-no-result': copy.summaryDisagreement,
} as const satisfies Record<AcceptanceStanding, string>;

function acceptanceText(facts: Compared, run: Pick<Run, 'resultRevisionId'>) {
  const accepted = facts.acceptedRevisionId === null ? null : <code>{facts.acceptedRevisionId}</code>;
  const own = run.resultRevisionId === null ? null : <code>{run.resultRevisionId}</code>;
  switch (facts.acceptance) {
    case 'none': return copy.none;
    case 'unrecorded': return copy.unrecorded;
    case 'same-recorded': return displayMessage(copy.sameRecorded, { revisionId: accepted });
    case 'same-unrecorded': return displayMessage(copy.sameUnrecorded, { revisionId: accepted });
    case 'superseded': return displayMessage(copy.superseded, { own, accepted });
    case 'other': return displayMessage(copy.other, { accepted });
    case 'unattributed': return displayMessage(copy.unattributed, { accepted });
    case 'disagreement-latest': return displayMessage(copy.disagreementLatest, { own, accepted });
    case 'disagreement-no-result': return displayMessage(copy.disagreementNoResult, { accepted });
  }
}

/** One comparison request, bound to the attempt observation (its version) that was shown when it was requested. */
type Request = { id: number; version: string };
type Outcome = { id: number; job: Received<Job> } | { id: number; error: string };

/**
 * The selected attempt's place in its job. Like the other attempt panels, it reads only on request; until then it states
 * the boundary and links to the job overview, which owns the accepted reconstruction. A comparison answers only the
 * attempt version it was requested for: refreshing the attempt to another version discards it, settled or in flight.
 */
export function AttemptStanding({ jobId, run, basePath, onDeleted, departingFocus }: {
  jobId: string; run: Pick<Run, 'runId' | 'version' | 'state' | 'acceptance' | 'resultRevisionId'>; basePath: string;
  /** A confirmed RESOURCE_GONE tombstone ends the routed attempt instead of this panel (#512). */
  onDeleted?: (failure: unknown) => void;
  departingFocus?: () => Element | null;
}) {
  const { client } = usePrivateTransport(basePath);
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  const departing = useRef(departingFocus); departing.current = departingFocus;
  /**
   * The current comparison request, and whether an earlier one was discarded because the attempt version changed. They are
   * one state value so a discard can clear exactly the request it was decided for, never a newer one requested meanwhile.
   */
  const [selection, setSelection] = useState<{ request: Request | null; discarded: boolean }>({ request: null, discarded: false });
  const { request, discarded } = selection;
  // Request IDs only increase, so an outcome or an ending read of an earlier request never matches a later one.
  const nextId = useRef(0);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  // Set once a job record has been compared, so a failed first read still offers the first comparison.
  const [compared, setCompared] = useState(false);
  /**
   * The request whose read is outstanding. It is explicit state, not derived from the attempt version, so the button stays
   * disabled until the read settles or a version change ends it, and either path can return focus a browser removed.
   */
  const [active, setActive] = useState<number | null>(null);
  const control = useRef<HTMLButtonElement>(null);
  const settledFrom = useRef<Element | null>(null);
  // The button is disabled while its read is outstanding; a browser that blurred it gets focus back once it settles.
  useLayoutEffect(() => {
    const from = settledFrom.current; settledFrom.current = null;
    restoreSettledFocus(from, null);
  });
  const bound = request !== null && request.version === run.version;
  useEffect(() => {
    if (request === null) return;
    // Ending a read records the departing control while the button is still disabled; the render that re-enables it then
    // returns focus a browser removed (#502). It runs once the read settles or when an attempt version change ends it.
    const end = (next?: Outcome) => {
      const from = departing.current?.() ?? null; settledFrom.current = from === control.current ? from : null;
      if (next) { setOutcome(next); if ('job' in next) setCompared(true); }
      setActive(current => current === request.id ? null : current);
    };
    // A request for another attempt version is never sent or applied; changing the version aborts one in flight and
    // clears the request, so an attempt version that recurs later cannot revive the comparison read for it.
    if (request.version !== run.version) {
      end();
      setSelection(current => current.request === request ? { request: null, discarded: true } : current);
      return;
    }
    const controller = new AbortController();
    let finished = false;
    const settle = (next: Outcome) => { finished = true; end(next); };
    void client.get('job', `/jobs/${jobId}`, { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      settle(response.data.jobId === jobId ? { id: request.id, job: receive(response.data) } : { id: request.id, error: copy.mismatch });
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (isDeletedJob(failure) && deletedHandler.current) { deletedHandler.current(failure); return; }
      settle({ id: request.id, error: withApiFailureReference(metadataFailureKind(failure) === 'session' ? copy.session : copy.failed, failure) });
    });
    return () => { controller.abort(); if (!finished) end(); };
  }, [client, jobId, request, run.version]);
  const settled = bound && outcome?.id === request.id ? outcome : null;
  const loading = active !== null;
  const changed = discarded || (request !== null && !bound);
  const observation = settled && 'job' in settled ? settled.job : null;
  const facts = observation ? attemptStanding(observation.value, run) : null;
  const standing = facts && facts.position !== 'unbound' ? facts : null;
  const sameRevision = standing?.acceptance === 'same-recorded' || standing?.acceptance === 'same-unrecorded';
  const summary = facts === null ? '' : standing === null ? copy.unbound : textMessage(copy.summary, {
    position: standing.position === 'latest' ? copy.summaryLatest : copy.summaryEarlier,
    acceptance: acceptanceSummary[standing.acceptance],
  });
  // One persistent polite region, present before it is filled: visible while reading or after a discarded comparison, and
  // screen-reader only for the settled summary, whose full wording and identities are in the facts below.
  const announcement = loading && bound ? copy.reading : changed ? copy.changed : summary;
  // The unbound outcome has no facts list, so its sentence is shown once, by the visible region itself.
  const visible = (loading && bound) || changed || (facts !== null && standing === null);
  return <section aria-labelledby="attempt-standing-title" class="attempt-standing" aria-busy={loading}>
    <h2 id="attempt-standing-title">{copy.title}</h2>
    <p>{sameRevision ? copy.boundaryAcceptedRevision : copy.boundary}</p>
    <p><a href={jobPath(basePath, jobId)}>{copy.jobWork}</a></p>
    <button type="button" ref={control} disabled={loading}
      onClick={() => { const id = ++nextId.current; setSelection({ request: { id, version: run.version }, discarded: false }); setActive(id); }}>{compared ? copy.refresh : copy.read}</button>
    <p role="status" class={visible ? undefined : 'sr-only'}>{announcement}</p>
    {settled && 'error' in settled && <p role="alert">{settled.error}</p>}
    {observation && facts && <>
      <MetadataReceipt kind="job" receipt={observation.receipt} />
      {standing !== null && <dl class="job-facts" aria-label={copy.facts}>
        <dt>{copy.position}</dt>
        <dd>{standing.position === 'latest' ? copy.latest : <>
          {displayMessage(copy.earlier, { runId: <code>{standing.latestRunId}</code> })}{' '}
          <a href={runPath(basePath, jobId, standing.latestRunId)} aria-label={textMessage(copy.openLatestFor, { runId: standing.latestRunId })}>{copy.openLatest}</a>
        </>}</dd>
        <dt>{copy.accepted}</dt><dd>{acceptanceText(standing, run)}</dd>
      </dl>}
    </>}
  </section>;
}
