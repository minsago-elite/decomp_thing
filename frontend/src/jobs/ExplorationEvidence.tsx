import { explorationEvidenceCopy as copy } from '../copy/attempt';
import { message as displayMessage } from '../shared/messages';
import { usePrivateTransport } from '../session/PrivateTransport';
import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import { isDeletedJob } from '../shared/retainMetadata';
import type { Report } from '../api/generated';
import { withApiFailureReference } from '../api/errors';
import { ExplorationCases } from './ExplorationCases';
import { OutputSignatureBreadth } from './OutputSignatureBreadth';
import { useExplorationSelection, ownsExplorationRead } from './explorationNavigation';
import { useTraversalFocus } from '../shared/traversalFocus';
import { restoreSettledFocus, useDepartingFocus } from '../shared/departingFocus';

import { receive } from '../shared/receiptTime';
import type { Received } from '../shared/receiptTime';
import { MetadataReceipt } from '../shared/MetadataReceipt';

/** The retained-case format this report's artifact can show, or undefined when its case details cannot be shown. */
function caseSchemaVersion(report: Report | undefined): 1 | 2 | null | undefined {
  if (!report?.sourceArtifact || report.sourceArtifact.content?.projection === 'unavailable'
    || (report.state !== 'available' && report.state !== 'partial') || report.adapterVersion !== 1) return undefined;
  const version = report.producerSchemaVersion;
  if (version === null) return null;
  if (version === 2 && report.state === 'available') return 2;
  if (version === 1 && report.state === 'partial') return 1;
  return undefined;
}

export function ExplorationEvidence({ jobId, runId, basePath, onDeleted }: { jobId: string; runId: string; basePath: string;
  /** A confirmed RESOURCE_GONE tombstone ends the routed attempt instead of this panel (#512). */
  onDeleted?: (failure: unknown) => void;
}) {
  const { client } = usePrivateTransport(basePath);
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  // In the routed workbench the read report and its case selection are attempt URL state (#495).
  const selection = useExplorationSelection();
  const requested = selection.saved !== null;
  // Back or Forward that closes the report, or the case list inside it, hands removed focus to this panel's read control.
  const panel = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const readControl = useRef<HTMLButtonElement>(null);
  // The read control is disabled while its read runs, which blurs it in Chrome; it gets focus back once the read settles.
  const departingFocus = useDepartingFocus(panel);
  const settledFrom = useRef<Element | null>(null);
  useLayoutEffect(() => {
    const from = settledFrom.current; settledFrom.current = null;
    restoreSettledFocus(from, readControl.current);
  });
  const settle = () => { const from = departingFocus(); settledFrom.current = from === readControl.current ? from : null; };
  const [stored, setReport] = useState<Received<Report> | null>(null);
  const [storedLoading, setLoading] = useState(false);
  const [storedError, setError] = useState('');
  // Render from the address, so an entry without a read report never shows the previous entry's report.
  const observation = requested ? stored : null, loading = requested && storedLoading, error = requested ? storedError : '';
  const report = observation?.value;
  // The check waits for a restored report read, which disables the read control while it runs.
  useTraversalFocus(panel, selection.search, () => readControl.current?.disabled ? heading.current : readControl.current,
    !requested || (!loading && (report !== undefined || error !== '')));
  useLayoutEffect(() => {
    // An entry without a read report shows the unread panel; Back to it discards the report, as before it was read.
    if (!requested) { setReport(null); setError(''); setLoading(false); return; }
    const controller = new AbortController();
    const stillHere = () => !controller.signal.aborted && ownsExplorationRead(selection.pathname);
    if (!stillHere()) return;
    setLoading(true); setError(''); setReport(null);
    void client.get('report', `/jobs/${jobId}/runs/${runId}/reports/exploration`, { signal: controller.signal }).then(response => {
      if (!stillHere()) return;
      const value = response.data;
      settle();
      if (value.binding.jobId !== jobId || value.binding.runId !== runId || value.reportType !== 'exploration') {
        setError(copy.theReportDoesNotBelongToTheRequestedAttempt); setLoading(false); return;
      }
      setReport(receive(value)); setLoading(false);
    }).catch((failure: unknown) => {
      if (!stillHere()) return;
      if (isDeletedJob(failure) && deletedHandler.current) { deletedHandler.current(failure); return; }
      settle();
      setError(withApiFailureReference(copy.explorationEvidenceCouldNotBeReadCheckTheSessionAnd, failure)); setLoading(false);
    }).finally(() => { if (stillHere()) setLoading(false); });
    return () => { controller.abort(); };
  }, [client, jobId, runId, requested, selection.pathname, selection.refresh]);
  const summary = report?.summary && 'confidence' in report.summary ? report.summary : null;
  const savedCases = selection.saved?.cases ?? null;
  const caseSchema = caseSchemaVersion(report);
  return <section aria-labelledby="exploration-evidence-title" ref={panel}>
    <h2 id="exploration-evidence-title" ref={heading} tabIndex={-1}>{copy.explorationEvidence}</h2>
    {selection.invalid && <p role="alert">{copy.invalidSaved}</p>}
    {selection.savedTooLong && <p role="alert">{copy.savedAddressTooLong}</p>}
    {selection.tooLong && <p role="alert">{copy.addressTooLong}</p>}
    {/* Refreshing reads the report again and closes its case list, in place. */}
    <button type="button" ref={readControl} disabled={loading} onClick={() => selection.select({ cases: null }, { replace: requested, reread: true })}>
      {requested ? copy.refreshExplorationEvidence : copy.readExplorationEvidence}</button>
    {loading && <p role="status">{copy.readingExplorationEvidence}</p>}
    {error && <p role="alert">{error}</p>}
    {report && savedCases !== null && caseSchema === undefined && <p role="alert">{copy.savedCasesUnavailable}</p>}
    {report && <>
      <MetadataReceipt kind="exploration" receipt={observation?.receipt} />
      <p>{displayMessage(copy.state, { state: report.state, authority: report.authority })}</p>
      <dl id="exploration-report-binding" class="job-facts" aria-label={copy.reportBinding}>
        <dt>{copy.reportIdentity}</dt><dd><code>{report.reportId}</code></dd>
        <dt>{copy.reportJob}</dt><dd><code>{report.binding.jobId}</code></dd>
        <dt>{copy.reportAttempt}</dt><dd><code>{report.binding.runId ?? copy.bindingNotRecorded}</code></dd>
        <dt>{copy.reportRevision}</dt><dd><code>{report.binding.revisionId ?? copy.bindingNotRecorded}</code></dd>
      </dl>
      {report.limitations.length > 0 ? <ul aria-label={copy.evidenceLimitations}>{report.limitations.map((text, index) => <li key={index}>{text}</li>)}</ul>
        : report.state !== 'available' && <p role="status">{displayMessage(copy.unsuccessful, { state: report.state })}</p>}
      {summary ? <><p>{copy.heuristicInterpretation}</p><dl class="job-facts">
        <dt>{copy.candidateInputs}</dt><dd>{summary.candidateCount}</dd>
        <dt>{copy.expandedOutputSignatures}</dt><dd>{summary.expandedOutputSignatures}</dd>
        <dt>{copy.producerConfidenceScore}</dt><dd>{summary.confidence.score}</dd>
        <dt>{copy.inputsObserved}</dt><dd>{summary.confidence.inputCount}</dd>
        <dt>{copy.inputSources}</dt><dd>{summary.confidence.sourceCount}</dd>
        <dt>{copy.outputSignatures}</dt><dd>{summary.confidence.outputSignatureCount}</dd>
        <dt>{copy.newOutputSignatures}</dt><dd>{summary.confidence.newOutputSignatureCount}</dd>
        <dt>{copy.producerReportsSandboxing}</dt><dd>{summary.confidence.sandboxed ? copy.yes : copy.no}</dd>
        <dt>{copy.producerReportsNetworkIsolation}</dt><dd>{summary.confidence.networkIsolated ? copy.yes : copy.no}</dd>
      </dl><OutputSignatureBreadth summary={summary} bindingId="exploration-report-binding" /></> : <p role="status">{copy.noNumericSummaryIsAvailableFromTheseReportBytesMissing}</p>}
      {report.sourceArtifact && <>
        <p>{displayMessage(copy.artifact, { bytes: report.sourceArtifact.sizeBytes, digest: <code>{report.sourceArtifact.sha256}</code> })}</p>
        <p>{copy.theDigestIdentifiesTheObservedBytesItDoesNotValidate}</p>
        {report.sourceArtifact.content?.projection === 'unavailable'
          ? <p><strong>{copy.explorationDownloadUnavailable}</strong></p>
          : <>{report.sourceArtifact.content?.projection === 'redacted' && <p>{copy.explorationDownloadRedacted}</p>}
            <a href={report.sourceArtifact.contentHref} download="exploration.json">{copy.downloadObservedExplorationJSON}</a></>}
        {caseSchema !== undefined &&
          <ExplorationCases key={`${jobId}/${runId}/${report.sourceArtifact.sha256}`} artifact={report.sourceArtifact} jobId={jobId} runId={runId}
            basePath={basePath} producerSchemaVersion={caseSchema} {...(onDeleted && { onDeleted })} />}
      </>}
      <p>{copy.explorationObservationsDoNotEstablishAcceptedReconstruction}</p>
    </>}
  </section>;
}
