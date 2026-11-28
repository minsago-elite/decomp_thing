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

/** How one attempt relates to the job's accepted revision, decided only from recorded identities. */
export type AcceptanceStanding = 'none' | 'recorded' | 'superseded' | 'other' | 'unconfirmed' | 'unrecorded';

export type AttemptStandingFacts =
  | { position: 'latest' | 'earlier'; latestRunId: string; acceptance: AcceptanceStanding; acceptedRevisionId: string | null }
  /** A job that lists no latest attempt cannot be compared with an attempt that exists. */
  | { position: 'unbound' };

/**
 * Compare one attempt observation with one job observation (#502). Only the job record names the accepted revision; an
 * attempt's own recorded acceptance identifies it only when both name the same revision, so an earlier or superseded
 * attempt is never presented as the accepted reconstruction. Disagreeing observations are reported, not reconciled.
 */
export function attemptStanding(job: Pick<Job, 'latestRunId' | 'acceptedRevisionId'>,
  run: Pick<Run, 'runId' | 'acceptance' | 'resultRevisionId'>): AttemptStandingFacts {
  if (job.latestRunId === null) return { position: 'unbound' };
  const accepted = job.acceptedRevisionId, ownAcceptance = run.acceptance === 'accepted';
  const acceptance: AcceptanceStanding = accepted === null ? (ownAcceptance ? 'unrecorded' : 'none')
    : run.resultRevisionId === accepted ? (ownAcceptance ? 'recorded' : 'unconfirmed')
      : ownAcceptance ? 'superseded' : 'other';
  return { position: job.latestRunId === run.runId ? 'latest' : 'earlier', latestRunId: job.latestRunId, acceptance, acceptedRevisionId: accepted };
}

function acceptanceText(facts: Extract<AttemptStandingFacts, { position: 'latest' | 'earlier' }>, run: Pick<Run, 'resultRevisionId'>) {
  const accepted = facts.acceptedRevisionId === null ? null : <code>{facts.acceptedRevisionId}</code>;
  const own = run.resultRevisionId === null ? null : <code>{run.resultRevisionId}</code>;
  switch (facts.acceptance) {
    case 'none': return copy.none;
    case 'unrecorded': return copy.unrecorded;
    case 'recorded': return displayMessage(copy.recorded, { revisionId: accepted });
    case 'unconfirmed': return displayMessage(copy.unconfirmed, { revisionId: accepted });
    case 'superseded': return displayMessage(copy.superseded, { own, accepted });
    case 'other': return displayMessage(copy.other, { accepted });
  }
}

/**
 * The selected attempt's place in its job. Like the other attempt panels, it reads only on request; until then it states
 * the boundary and links to the job overview, which owns the accepted reconstruction.
 */
export function AttemptStanding({ jobId, run, basePath, onDeleted, departingFocus }: {
  jobId: string; run: Pick<Run, 'runId' | 'acceptance' | 'resultRevisionId'>; basePath: string;
  /** A confirmed RESOURCE_GONE tombstone ends the routed attempt instead of this panel (#512). */
  onDeleted?: (failure: unknown) => void;
  departingFocus?: () => Element | null;
}) {
  const { client } = usePrivateTransport(basePath);
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  const departing = useRef(departingFocus); departing.current = departingFocus;
  const [request, setRequest] = useState(0);
  const [observation, setObservation] = useState<Received<Job> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const control = useRef<HTMLButtonElement>(null);
  const settledFrom = useRef<Element | null>(null);
  // The button is disabled while its read is outstanding; a browser that blurred it gets focus back once it settles.
  useLayoutEffect(() => {
    const from = settledFrom.current; settledFrom.current = null;
    restoreSettledFocus(from, null);
  });
  useEffect(() => {
    if (!request) return;
    const controller = new AbortController();
    const settle = () => { const from = departing.current?.() ?? null; settledFrom.current = from === control.current ? from : null; };
    setLoading(true); setError(''); setObservation(null);
    void client.get('job', `/jobs/${jobId}`, { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      settle();
      if (response.data.jobId !== jobId) { setError(copy.mismatch); return; }
      setObservation(receive(response.data));
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (isDeletedJob(failure) && deletedHandler.current) { deletedHandler.current(failure); return; }
      settle();
      setError(withApiFailureReference(metadataFailureKind(failure) === 'session' ? copy.session : copy.failed, failure));
    }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => { controller.abort(); };
  }, [client, jobId, request]);
  const job = observation?.value;
  const facts = job ? attemptStanding(job, run) : null;
  return <section aria-labelledby="attempt-standing-title" class="attempt-standing">
    <h2 id="attempt-standing-title">{copy.title}</h2>
    <p>{copy.boundary}</p>
    <p><a href={jobPath(basePath, jobId)}>{copy.jobWork}</a></p>
    <button type="button" ref={control} disabled={loading} onClick={() => setRequest(value => value + 1)}>{request ? copy.refresh : copy.read}</button>
    {loading && <p role="status">{copy.reading}</p>}
    {error && <p role="alert">{error}</p>}
    {facts && <>
      <MetadataReceipt kind="job" receipt={observation?.receipt} />
      {facts.position === 'unbound' ? <p role="status">{copy.unbound}</p> : <dl class="job-facts" aria-label={copy.facts}>
        <dt>{copy.position}</dt>
        <dd>{facts.position === 'latest' ? copy.latest : <>
          {displayMessage(copy.earlier, { runId: <code>{facts.latestRunId}</code> })}{' '}
          <a href={runPath(basePath, jobId, facts.latestRunId)} aria-label={textMessage(copy.openLatestFor, { runId: facts.latestRunId })}>{copy.openLatest}</a>
        </>}</dd>
        <dt>{copy.accepted}</dt><dd>{acceptanceText(facts, run)}</dd>
      </dl>}
    </>}
  </section>;
}
