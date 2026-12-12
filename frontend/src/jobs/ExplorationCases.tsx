import { useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import type { Artifact } from '../api/generated';
import { withApiFailureReference } from '../api/errors';
import { isDeletedJob } from '../shared/retainMetadata';
import { usePrivateTransport } from '../session/PrivateTransport';
import { explorationCasesCopy as copy } from '../copy/attempt';
import { message, textMessage } from '../shared/messages';
import { bytePreview, CASE_PAGE_SIZE, parseRetainedCases, textPreview } from './explorationCases';
import type { RetainedCase, RetainedCases } from './explorationCases';
import type { FailureRetainedCase, FailureRetainedCases } from './explorationFailureCases';
import { parsePartialCases } from './explorationPreparationCases';
import type { PreparationCase, PreparationCases } from './explorationPreparationCases';
import { explorationLocation, useExplorationSelection, ownsExplorationRead } from './explorationNavigation';
import type { ExplorationCaseLocation } from './explorationNavigation';
import { useTraversalFocus } from '../shared/traversalFocus';
import { restoreSettledFocus, useDepartingFocus } from '../shared/departingFocus';

import { receive } from '../shared/receiptTime';
import type { Received } from '../shared/receiptTime';
import { MetadataReceipt } from '../shared/MetadataReceipt';

function failureCase(value: RetainedCase): FailureRetainedCase | null {
  return 'sample' in value ? value as FailureRetainedCase : null;
}
function preparationCase(value: RetainedCase): PreparationCase | null {
  return 'group' in value ? value as PreparationCase : null;
}
function caseKey(value: RetainedCase): string {
  const partial = failureCase(value);
  const preparation = preparationCase(value);
  return partial ? JSON.stringify([partial.sample, partial.index]) : preparation ? JSON.stringify([preparation.group, preparation.index]) : value.id;
}
function caseName(value: RetainedCase): string {
  const partial = failureCase(value);
  const preparation = preparationCase(value);
  if (preparation) return textMessage(copy.preparationCase, { group: copy.preparationGroups[preparation.group], index: preparation.index, id: textPreview(value.id).text });
  return partial ? textMessage(copy.sampleCase, { sample: copy.sampleLabels[partial.sample], index: partial.index, id: textPreview(value.id).text }) : textPreview(value.id).text;
}

function Preview({ value }: { value: string }) {
  const preview = textPreview(value);
  return <><code>{preview.text}</code>{preview.truncated && <span> {copy.truncated}</span>}</>;
}
function Bytes({ label, value }: { label: string; value: string }) {
  const preview = bytePreview(value);
  return <section>
    <h5>{label}</h5>
    <p>{message(copy.bytes, { count: preview.bytes })}{preview.truncated && <> {copy.first128Bytes}</>}</p>
    <dl><dt>{copy.hex}</dt><dd><code>{preview.hex || copy.empty}</code></dd>
      <dt>{copy.escapedBytes}</dt><dd><code>{preview.text || copy.empty}</code></dd></dl>
  </section>;
}
function CaseDetail({ value, artifact, jobId, runId, partial }: { value: RetainedCase; artifact: Artifact; jobId: string; runId: string; partial: FailureRetainedCases | null }) {
  const position = failureCase(value);
  const preparation = preparationCase(value);
  return <section aria-labelledby="retained-case-title" class="retained-case-detail">
    <h4 id="retained-case-title">{copy.caseDetails}</h4>
    <dl class="job-facts"><dt>{copy.caseIdentity}</dt><dd><Preview value={value.id} /></dd>
      <dt>{copy.reportedSource}</dt><dd><Preview value={value.source} /></dd>
      <dt>{copy.job}</dt><dd><code>{jobId}</code></dd><dt>{copy.attempt}</dt><dd><code>{runId}</code></dd>
      <dt>{copy.artifactDigest}</dt><dd><code>{artifact.sha256}</code></dd>
      {position && <><dt>{copy.samplePosition}</dt><dd>{message(copy.position, { sample: copy.sampleLabels[position.sample], index: position.index })}</dd></>}
      {preparation && <><dt>{copy.preparationPosition}</dt><dd>{caseName(value)}</dd></>}
    </dl>
    <h5>{copy.argumentVector}</h5>
    {value.args.length === 0 ? <p>{copy.noArguments}</p> : <>
      <ol start={0}>{value.args.slice(0, 32).map((arg, index) => <li key={index}><Preview value={arg} /></li>)}</ol>
      {value.args.length > 32 && <p>{message(copy.firstArguments, { total: value.args.length })}</p>}
    </>}
    <Bytes label={copy.stdin} value={value.stdinHex} />
    {value.observation ? <>
      <p>{message(copy.exitCode, { value: value.observation.exitCode })}</p>
      <p>{message(copy.isolation, { value: value.observation.networkIsolated ? copy.yes : copy.no })}</p>
      <Bytes label={copy.stdout} value={value.observation.stdoutHex} />
      <Bytes label={copy.stderr} value={value.observation.stderrHex} />
    </> : position?.outcome === 'failed' && partial ? <p role="status">{copy.failureReasons[partial.failure.code]} <code>{partial.failure.code}</code></p>
      : <p role="status">{preparation ? copy.preparationUnobserved : position ? copy.unobserved : copy.observationMissing}</p>}
    <a href={artifact.contentHref} download="exploration.json">{copy.retainedRecord}</a>
    <p>{preparation ? copy.preparationReference : copy.reference}</p>
  </section>;
}

type CaseView = { source: string; sourceIndex: number | null; page: number; selected: number | null; mismatch: boolean };
const firstView: CaseView = { source: '', sourceIndex: null, page: 0, selected: null, mismatch: false };

/**
 * Resolve saved positions against the exact parsed artifact. A source, page or case that this artifact does not have
 * is reported and falls back to all cases from the first page; it never selects a different case in its place.
 */
export function resolveCaseView(data: RetainedCases | FailureRetainedCases | PreparationCases, saved: ExplorationCaseLocation): CaseView {
  const mismatch = { ...firstView, mismatch: true };
  const source = saved.source === null ? '' : data.sources[saved.source];
  if (source === undefined) return mismatch;
  const filtered = data.cases.flatMap((value, index) => !source || value.source === source ? [index] : []);
  const page = saved.page - 1;
  if (page > 0 && page * CASE_PAGE_SIZE >= filtered.length) return mismatch;
  if (saved.selected !== null) {
    const position = filtered.indexOf(saved.selected);
    if (position < page * CASE_PAGE_SIZE || position >= (page + 1) * CASE_PAGE_SIZE) return mismatch;
  }
  return { source, sourceIndex: saved.source, page, selected: saved.selected, mismatch: false };
}

/** Explicit read only; navigation and filters never submit a workflow or persist report bytes. */
type CasesProps = { artifact: Artifact; jobId: string; runId: string; basePath: string; producerSchemaVersion?: 1 | 2 | null;
  onDeleted?: (failure: unknown) => void };

export function ExplorationCases(props: CasesProps) {
  const scope = JSON.stringify([props.jobId, props.runId, props.basePath, props.artifact, props.producerSchemaVersion ?? null]);
  // Equivalent decoded descriptor objects retain one read; changed authority discards all private data.
  const artifact = useMemo(() => ({ ...props.artifact, binding: { ...props.artifact.binding } }), [scope]);
  return <CaseReader key={scope} {...props} artifact={artifact} />;
}

function CaseReader({ artifact, jobId, runId, basePath, producerSchemaVersion = null, onDeleted }: CasesProps) {
  const { client } = usePrivateTransport(basePath);
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  // The opened list, source filter, page and inspected case are attempt URL state in the routed workbench (#495).
  const selection = useExplorationSelection();
  const saved = selection.saved?.cases ?? null;
  // A selection saved for other bytes is explained without a read; this artifact's cases never stand in for it.
  const stale = saved !== null && saved.artifactSha256 !== artifact.sha256;
  // In the legacy embedding a read belongs to the client that issued it; changed authority discards its data.
  const [readClient, setReadClient] = useState<typeof client | null>(null);
  const active = saved !== null && !stale && (selection.routed || readClient === client);
  const [observation, setData] = useState<Received<RetainedCases | FailureRetainedCases | PreparationCases> | null>(null);
  const data = observation?.value;
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const section = useRef<HTMLElement>(null);
  const readControl = useRef<HTMLButtonElement>(null);
  // Read and Refresh are disabled while their read runs, which blurs them in Chrome; focus returns once it settles.
  const departingFocus = useDepartingFocus(section);
  const settledFrom = useRef<Element | null>(null);
  useLayoutEffect(() => {
    const from = settledFrom.current; settledFrom.current = null;
    restoreSettledFocus(from, readControl.current);
  });
  const settle = () => { const from = departingFocus(); settledFrom.current = from === readControl.current ? from : null; };
  useLayoutEffect(() => {
    if (!active) { setData(null); setError(''); setLoading(false); return; }
    const controller = new AbortController();
    const stillHere = () => !controller.signal.aborted && ownsExplorationRead(selection.pathname, artifact.sha256);
    if (!stillHere()) return;
    setLoading(true); setError(''); setData(null);
    void client.readArtifactText(artifact, { jobId, runId }, { signal: controller.signal }).then(text => {
      if (!stillHere()) return;
      settle();
      setData(receive(producerSchemaVersion === 1 ? parsePartialCases(text)
        : parseRetainedCases(text, producerSchemaVersion === 2 ? 2 : null))); setLoading(false);
    }).catch((failure: unknown) => {
      if (!stillHere()) return;
      if (isDeletedJob(failure) && deletedHandler.current) { deletedHandler.current(failure); return; }
      settle();
      setError(withApiFailureReference(copy.unavailable, failure)); setLoading(false);
    }).finally(() => { if (stillHere()) setLoading(false); });
    return () => { controller.abort(); };
  }, [artifact, jobId, runId, client, active, selection.pathname, selection.refresh, producerSchemaVersion]);
  const view = data && saved ? resolveCaseView(data, saved) : firstView;
  const { source, page, selected } = view;
  const filtered = useMemo(() => data?.cases.flatMap((value, index) => !source || value.source === source ? [{ value, index }] : []) ?? [], [data, source]);
  const visible = filtered.slice(page * CASE_PAGE_SIZE, (page + 1) * CASE_PAGE_SIZE);
  const detail = selected === null ? undefined : data?.cases[selected];
  const partial = data && 'failure' in data ? data : null;
  const preparation = data && 'preparation' in data ? data : null;
  /**
   * Filtering and paging push history. Inspecting another case on the same page and filter replaces the entry, so a
   * run of inspections takes one Back. A mismatched saved selection is replaced instead of kept as a Back destination.
   */
  const choose = (next: Omit<ExplorationCaseLocation, 'artifactSha256'>, inspect = false) =>
    selection.select({ cases: { artifactSha256: artifact.sha256, ...next } }, { replace: view.mismatch || inspect });
  const heading = useRef<HTMLHeadingElement>(null);
  // A page control disabled by its own page change (Next on the last page) hands focus to the case-list heading.
  const pagedFrom = useRef<HTMLButtonElement | null>(null);
  useLayoutEffect(() => {
    const control = pagedFrom.current; pagedFrom.current = null;
    if (!control || !(control.disabled || !control.isConnected)) return;
    const active = document.activeElement;
    if (active === null || active === document.body || active === control) heading.current?.focus();
  });
  const sourceControl = useRef<HTMLSelectElement>(null);
  const previousControl = useRef<HTMLButtonElement>(null);
  const nextControl = useRef<HTMLButtonElement>(null);
  // Back or Forward that removes the focused control lands on the control that leads back to the entry just left.
  useTraversalFocus(section, selection.search, (from, to) => {
    const enabled = (control: HTMLButtonElement | HTMLSelectElement | null) => control && !control.disabled ? control : null;
    if (!active) return readControl.current;
    const pressed = section.current?.querySelector<HTMLButtonElement>('button[aria-pressed="true"]');
    if (pressed) return pressed;
    const position = (search: string) => { try { return explorationLocation(search)?.cases ?? null; } catch { return null; } };
    const before = position(from), after = position(to);
    if (before && after && before.page !== after.page) {
      const toward = before.page > after.page ? nextControl.current : previousControl.current;
      const away = before.page > after.page ? previousControl.current : nextControl.current;
      return enabled(toward) ?? enabled(away) ?? heading.current;
    }
    if (before && after && before.source !== after.source) return sourceControl.current;
    return heading.current;
  }, !active || (!loading && (data !== undefined || error !== '')));
  return <section aria-labelledby="retained-cases-title" class="retained-cases" ref={section}>
    <h3 id="retained-cases-title" ref={heading} tabIndex={-1}>{copy.title}</h3>
    <p>{copy.scope}</p>
    {producerSchemaVersion === 1 ? <p>{copy.partialFormat}</p> : producerSchemaVersion === 2 ? <p>{copy.versionedOutcomes}</p> : <p>{copy.outcomesUnreported}</p>}
    {stale && <p role="alert">{message(copy.staleSaved, { digest: <code>{saved.artifactSha256}</code> })}</p>}
    {selection.tooLong && <p role="alert">{copy.addressTooLong}</p>}
    {/* Reading or refreshing opens all cases from the first page; refreshing, or replacing a stale selection, keeps the entry. */}
    <button type="button" ref={readControl} disabled={active && loading} onClick={() => {
      setReadClient(client);
      selection.select({ cases: { artifactSha256: artifact.sha256, source: null, page: 1, selected: null } },
        { replace: active || stale, reread: true });
    }}>{active ? copy.refresh : copy.read}</button>
    {active && loading && <p role="status">{copy.loading}</p>}
    {active && error && <p role="alert">{error}</p>}
    {active && data && <>
      <MetadataReceipt kind="explorationCases" receipt={observation?.receipt} />
      {partial && <>
        <p role="status">{copy.failureReasons[partial.failure.code]} <code>{partial.failure.code}</code></p>
        <p>{message(copy.failurePosition, { sample: copy.sampleLabels[partial.failure.phase], index: partial.failure.candidateIndex })}</p>
        <table><caption>{copy.progress}</caption><thead><tr><th scope="col">{copy.sample}</th><th scope="col">{copy.planned}</th><th scope="col">{copy.completed}</th></tr></thead>
          <tbody>{(['baseline', 'expanded'] as const).map(sample => <tr key={sample}><th scope="row">{copy.sampleLabels[sample]}</th>
            <td>{partial.samples[sample].planned}</td><td>{partial.samples[sample].completed}</td></tr>)}</tbody></table>
      </>}
      {preparation && <>
        <p role="status">{copy.preparationReasons[preparation.preparation.code]} <code>{preparation.preparation.code}</code></p>
        <p>{message(copy.preparationStage, { stage: copy.preparationStages[preparation.preparation.stage] })}</p>
        <p>{copy.preparationScope}</p>
        <table><caption>{copy.preparationAvailability}</caption><thead><tr><th scope="col">{copy.preparationGroup}</th><th scope="col">{copy.availableCount}</th></tr></thead>
          <tbody>{(['seeds', 'angr', 'staticHints', 'expanded'] as const).map(group => <tr key={group}>
            <th scope="row">{copy.preparationGroups[group]}</th><td>{preparation.preparation.available[group] ?? copy.unknownCount}</td></tr>)}</tbody></table>
      </>}
      {producerSchemaVersion === 2 && data && 'retainedInputsOmitted' in data && data.cases.some(value => value.source === 'RETAINED_REGRESSION') &&
        <p role="status">{message(copy.retainedDisplayOnly, { count: data.cases.filter(value => value.source === 'RETAINED_REGRESSION').length })}</p>}
      {producerSchemaVersion === 2 && data && 'retainedInputsOmitted' in data && (data.retainedInputsOmitted ?? 0) > 0 &&
        <p role="status">{message(copy.retainedInputsOmitted, { count: data.retainedInputsOmitted })}</p>}
      {partial?.detailsOmitted || preparation?.detailsOmitted ? <>
        <p role="status">{preparation ? copy.preparationDetailsOmitted : copy.detailsOmitted}</p>
        {view.mismatch && <p role="alert">{copy.mismatchedOmitted}</p>}
        <a href={artifact.contentHref} download="exploration.json">{preparation ? copy.downloadPreparation : copy.downloadPartial}</a>
      </> : <>
      <p>{preparation ? message(copy.preparationInputCount, { total: data.cases.length })
        : message(copy.observationCount, { count: data.observationCount, total: data.cases.length })}</p>
      {view.mismatch && <p role="alert">{copy.mismatchedSaved}</p>}
      <label>{copy.filter} <select ref={sourceControl} value={view.sourceIndex === null ? '' : String(view.sourceIndex)} onChange={event => {
        const control = event.currentTarget, value = control.value, index = Number(value);
        // A refused filter leaves no state change to re-render, so the control shows the applied source again here.
        if (!choose({ source: value === '' || data.sources[index] === undefined ? null : index, page: 1, selected: null }))
          control.value = view.sourceIndex === null ? '' : String(view.sourceIndex);
      }}>
        <option value="">{copy.allSources}</option>
        {data.sources.map((value, index) => <option key={value} value={String(index)}>{textPreview(value).text}</option>)}
      </select></label>
      <p role="status">{message(copy.page, { count: visible.length, total: filtered.length, page: page + 1 })}</p>
      {filtered.length === 0 ? <p>{copy.emptyCases}</p> : <>
        <div class="retained-case-table" role="region" aria-label={copy.table} tabIndex={0}>
          <table><caption>{copy.table}</caption><thead><tr><th scope="col">{copy.caseIdentity}</th><th scope="col">{copy.reportedSource}</th><th scope="col">{copy.observation}</th><th scope="col">{copy.inspect}</th></tr></thead>
            <tbody>{visible.map(({ value, index }) => <tr key={caseKey(value)}>
              <th scope="row">{failureCase(value) || preparationCase(value) ? caseName(value) : <Preview value={value.id} />}</th><td><Preview value={value.source} /></td>
              <td>{value.observation ? message(copy.exitCode, { value: value.observation.exitCode })
                : failureCase(value)?.outcome === 'failed' && partial ? copy.failureReasons[partial.failure.code]
                  : preparation ? copy.preparationUnobserved : partial ? copy.unobserved : copy.notRecorded}</td>
              <td><button type="button" aria-pressed={selected === index} onClick={() => { choose({ source: view.sourceIndex, page: page + 1, selected: index }, true); }}>{message(copy.inspectCase, { id: caseName(value) })}</button></td>
            </tr>)}</tbody></table>
        </div>
        <nav aria-label={copy.pagination}>
          <button type="button" ref={previousControl} disabled={page === 0} onClick={event => {
            pagedFrom.current = event.currentTarget; choose({ source: view.sourceIndex, page, selected: null }); }}>{copy.previous}</button>
          <button type="button" ref={nextControl} disabled={(page + 1) * CASE_PAGE_SIZE >= filtered.length} onClick={event => {
            pagedFrom.current = event.currentTarget; choose({ source: view.sourceIndex, page: page + 2, selected: null }); }}>{copy.next}</button>
        </nav>
      </>}
      {detail && <CaseDetail value={detail} artifact={artifact} jobId={jobId} runId={runId} partial={partial} />}
      </>}
    </>}
  </section>;
}
