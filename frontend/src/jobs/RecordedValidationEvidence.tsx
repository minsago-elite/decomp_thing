import type { ComponentChildren, RefObject } from 'preact';
import { useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { listenForTraversal, TraversalCapture } from '../shared/traversalCapture';
import { useTraversalFocus } from '../shared/traversalFocus';
import { AddressTooLong } from '../shared/addressLength';
import type { Report, ValidationBytePreview, ValidationHistory, ValidationOwner } from '../api/generated';
import { withApiFailureReference } from '../api/errors';
import { isDeletedJob } from '../shared/retainMetadata';
import { recordedValidationCopy as copy } from '../copy/attempt';
import { commonCopy } from '../copy/common';
import { usePrivateTransport } from '../session/PrivateTransport';
import { ValidationSourceSnapshot } from './ValidationSourceSnapshot';
import { validationPageDownload } from './recordedValidationExport';
import { compareValidationSnapshots, validationComparisonSnapshot } from './recordedValidationComparison';
import type { ValidationComparisonSnapshot } from './recordedValidationComparison';
import { validationLocation, validationLocationOwner, validationObservationLocation, validationRouteLocation, validationRouteSearch, validationSearch } from './validationNavigation';
import type { ValidationLocation, ValidationNavigation } from './validationNavigation';
import { acceptReceipt, receiptOf } from '../shared/receiptTime';
import type { ReceiptTime } from '../shared/receiptTime';
import { MetadataReceipt } from '../shared/MetadataReceipt';
import { message, textMessage } from '../shared/messages';

/** Keep the focused action mounted and focusable while its read is pending. */
function ValidationAction({ busy, disabled, onClick, buttonRef, children, ...label }: {
  busy: boolean; disabled?: boolean; onClick: () => void; buttonRef?: RefObject<HTMLButtonElement>;
  children: ComponentChildren; 'aria-label'?: string;
}) {
  return <button type="button" ref={buttonRef ?? null} disabled={disabled ?? false} aria-disabled={busy || undefined}
    onClick={() => { if (!busy) onClick(); }} {...label}>{children}</button>;
}

function requestedValidation(search: string, preserveRouteContext = false) {
  try {
    const location = preserveRouteContext ? validationRouteLocation(search) : validationLocation(search);
    // Only validation-owned keys identify a restoration; other attempt query state (#495 artifact catalog) must not restart it.
    return { location, key: validationSearch(location), invalid: false, tooLong: false };
  }
  catch (failure: unknown) {
    return { location: null, key: 'invalid:' + search.slice(0, 4097), invalid: true, tooLong: failure instanceof AddressTooLong };
  }
}

export function RecordedValidationEvidence({ jobId, runId, basePath, navigation, onDeleted }: {
  jobId: string; runId: string; basePath: string; navigation?: ValidationNavigation;
  /** A current read's confirmed RESOURCE_GONE tombstone ends the routed attempt instead of this panel (#512). */
  onDeleted?: (failure: unknown) => void;
}) {
  const { client } = usePrivateTransport(basePath);
  const deletedHandler = useRef(onDeleted); deletedHandler.current = onDeleted;
  const binding = useMemo(() => ({ client, jobId, runId, active: null as AbortController | null,
    requestSearch: null as string | null }), [client, jobId, runId]);
  const activeBinding = useRef(binding); activeBinding.current = binding;
  const liveNavigation = useRef(navigation); liveNavigation.current = navigation;
  const installed = useRef<{ binding: typeof binding; key: string } | null>(null);
  const requested = useMemo(() => requestedValidation(navigation?.search ?? '', navigation?.preserveRouteContext),
    [navigation?.search, navigation?.preserveRouteContext]);
  const [comparisonPage, setComparisonPage] = useState(1);
  type View = { binding: typeof binding; locationKey: string; history: ValidationHistory | null; selected: ValidationOwner | null;
    report: Report | null; loading: boolean; error: string };
  const [stored, setStored] = useState<View | null>(null);
  const proposal = useRef<{ controller: AbortController; previous: View | null } | null>(null);
  const captures = useContext(TraversalCapture);
  const routed = navigation !== undefined;
  useLayoutEffect(() => {
    if (!routed) return;
    const retire = () => {
      const pending = proposal.current;
      if (!pending || pending.controller !== binding.active || activeBinding.current !== binding) return;
      proposal.current = null;
      pending.controller.abort();
      binding.active = null;
      setStored(pending.previous);
    };
    // A committed duplicate traversal may omit popstate. Sibling pushes keep the read's owned selection.
    const api = window.navigation;
    const onEntryChange = (event: NavigationCurrentEntryChangeEvent) => {
      if (event.navigationType === 'traverse') retire();
    };
    const unsubscribe = listenForTraversal(captures, retire);
    api?.addEventListener('currententrychange', onEntryChange);
    return () => {
      unsubscribe();
      api?.removeEventListener('currententrychange', onEntryChange);
    };
  }, [binding, captures, routed]);
  type Baseline = { binding: typeof binding; snapshot: ValidationComparisonSnapshot; history: ValidationHistory; owner: ValidationOwner; page: number;
    receipt: ReceiptTime | undefined };
  const [savedBaseline, setSavedBaseline] = useState<Baseline | null>(null);
  const baseline = savedBaseline?.binding === binding ? savedBaseline : null;
  const view = stored?.binding === binding && (!navigation || stored.locationKey === requested.key) ? stored : null;
  useEffect(() => () => {
    binding.active?.abort();
    if (proposal.current?.controller === binding.active) proposal.current = null;
  }, [binding]);
  const root = `/jobs/${jobId}/runs/${runId}`;

  function atRequestedLocation(): boolean {
    if (activeBinding.current !== binding) return false;
    const nav = liveNavigation.current;
    if (!nav) return true;
    const search = nav.currentSearch();
    return search !== null && requestedValidation(search, nav.preserveRouteContext).key === requested.key &&
      (!requested.invalid || search === nav.search);
  }
  function current(controller: AbortController): boolean {
    const nav = liveNavigation.current;
    const search = nav?.currentSearch();
    return activeBinding.current === binding && binding.active === controller && !controller.signal.aborted &&
      (nav ? search !== null && search !== undefined && requestedValidation(search, nav.preserveRouteContext).key === binding.requestSearch : binding.requestSearch === null);
  }
  function begin(mode: 'propose' | 'restore', history: ValidationHistory | null = null, selected: ValidationOwner | null = null) {
    binding.active?.abort();
    const controller = new AbortController(); binding.active = controller;
    binding.requestSearch = liveNavigation.current ? requested.key : null;
    proposal.current = mode === 'propose' && liveNavigation.current
      ? { controller, previous: view } : null;
    if (liveNavigation.current) installed.current = { binding, key: requested.key };
    // An explicit routed read is a proposal until its result fits the current address.
    // A route restore has no matching applied view and starts empty.
    const applied = navigation && view ? view : { binding, locationKey: requested.key, history, selected, report: null };
    setStored({ ...applied, loading: true, error: '' });
    return controller;
  }
  function failed(controller: AbortController, failure: unknown, restoring = false) {
    if (current(controller)) {
      proposal.current = null;
      if (isDeletedJob(failure) && deletedHandler.current) { binding.active = null; deletedHandler.current(failure); return; }
      setSavedBaseline(null); setComparisonPage(1);
      setStored({ binding, locationKey: requested.key, history: null, selected: null, report: null, loading: false,
        error: withApiFailureReference(restoring ? copy.savedSelectionUnavailable : copy.failed, failure) });
    }
  }
  function publish(history: ValidationHistory, owner: ValidationOwner | null, report: Report | null, saved: Baseline | null, window = 1): string | null {
    const nav = liveNavigation.current;
    if (!nav) return '';
    const actualSearch = nav.currentSearch();
    if (activeBinding.current !== binding || actualSearch === null || requestedValidation(actualSearch, nav.preserveRouteContext).key !== requested.key ||
      (requested.invalid && actualSearch !== nav.search)) return null;
    proposal.current = null;
    let location: ValidationLocation | null = null;
    if (history.graphSha256 !== null && history.page !== null) {
      location = { graphSha256: history.graphSha256, historyPage: history.page,
        selected: owner && report ? validationObservationLocation(history, owner, report) : null,
        baseline: saved ? { historyPage: saved.history.page!, ownerKind: saved.snapshot.ownerKind,
          ownerId: saved.snapshot.ownerId, candidateId: saved.snapshot.candidateId,
          sourceSha256: saved.snapshot.sourceSha256, corpusSha256: saved.snapshot.corpusSha256,
          reportId: saved.snapshot.reportId, casePage: saved.page } : null, comparisonPage: window };
    }
    const selectedSearch = validationSearch(location);
    let search: string;
    try { search = nav.preserveRouteContext ? validationRouteSearch(actualSearch, selectedSearch) : selectedSearch; }
    catch {
      // Other attempt query state leaves no room for this selection: keep the address, end the read and explain.
      binding.active = null;
      setStored({ binding, locationKey: requested.key, history: view?.history ?? null, selected: view?.selected ?? null,
        report: view?.report ?? null, loading: false, error: copy.addressTooLong });
      return null;
    }
    installed.current = { binding, key: selectedSearch }; binding.requestSearch = selectedSearch;
    if (selectedSearch !== requested.key) nav.navigate(search, actualSearch);
    return selectedSearch;
  }
  async function loadHistory(controller: AbortController, page?: number, graph?: string) {
    const query = page === undefined ? '' : `?historyGraph=${graph}&historyPage=${page}`;
    const { data } = await client.get('validationHistory', `${root}/validation-history${query}`, { signal: controller.signal });
    if (!current(controller)) throw new Error('obsolete validation history');
      if (data.binding.jobId !== jobId || data.binding.runId !== runId || data.binding.revisionId !== null ||
        data.authority !== 'recorded-metadata' || (page !== undefined && (data.page !== page || data.graphSha256 !== graph)))
        throw new Error('validation history binding');
    return acceptReceipt(data);
  }
  async function loadReport(controller: AbortController, history: ValidationHistory, owner: ValidationOwner, page: number, reportId?: string) {
    const failureOwner = owner.ownerKind === 'run-failure';
    const ownerKey = owner.ownerKind === 'attempt' ? 'historyEvidence' : failureOwner ? 'historyFailureRun' : 'historyRunEvidence';
    const query = `historyGraph=${history.graphSha256}&historyPage=${history.page}&${ownerKey}=${owner.ownerId}&historyValidationPage=${page}`;
    const { data } = await client.get('report', `${root}/reports/revision-validation?${query}`, { signal: controller.signal });
    if (!current(controller)) throw new Error('obsolete validation report');
      const cases = data.validationCases;
      const failure = data.validationFailure;
      if (data.binding.jobId !== jobId || data.binding.runId !== runId || data.binding.revisionId !== owner.candidateId ||
        data.reportType !== 'revision-validation' || data.authority !== 'observations' || data.acceptance !== 'not-evaluated' ||
        data.acceptanceArtifactId !== null || data.sourceArtifact !== null || (reportId !== undefined && data.reportId !== reportId) ||
        (data.summary !== null && (!('sourceSha256' in data.summary) || data.summary.sourceSha256 !== owner.sourceSha256)) ||
        (data.state === 'available' && !(failureOwner ? failure : cases)) ||
        (failureOwner ? Boolean(cases) || data.summary !== null : Boolean(failure)) ||
        (failure && (failure.graphSha256 !== history.graphSha256 || failure.ownerId !== owner.ownerId ||
          failure.sourceSha256 !== owner.sourceSha256 || failure.corpusSha256 !== owner.corpusSha256 ||
          failure.classification !== owner.failureKind)) ||
        (cases && (cases.graphSha256 !== history.graphSha256 || cases.ownerKind !== owner.ownerKind || cases.ownerId !== owner.ownerId ||
          cases.sourceSha256 !== owner.sourceSha256 || cases.corpusSha256 !== owner.corpusSha256 ||
          cases.normalOutcome !== owner.normalOutcome || cases.page !== page))) throw new Error('validation receipt binding');
    return acceptReceipt(data);
  }
  async function readHistory(page?: number, graph?: string) {
    if (!atRequestedLocation()) return;
    const saved = page === undefined ? null : baseline;
    const controller = begin('propose');
    try {
      const data = await loadHistory(controller, page, graph);
      if (!current(controller)) return;
      const retained = saved?.snapshot.graphSha256 === data.graphSha256 ? saved : null;
      const locationKey = publish(data, null, null, retained);
      if (locationKey === null) return;
      setSavedBaseline(retained); setComparisonPage(1);
      setStored({ binding, locationKey, history: data, selected: null, report: null, loading: false, error: '' });
    } catch (failure: unknown) { failed(controller, failure); }
  }
  async function readCases(history: ValidationHistory, owner: ValidationOwner, page = 1, reportId?: string, nextBaseline = baseline) {
    if (!atRequestedLocation()) return;
    if (!owner.canInspect || history.graphSha256 === null || history.page === null) return;
    const retained = nextBaseline?.snapshot.graphSha256 === history.graphSha256 ? nextBaseline : null;
    const controller = begin('propose', history, owner);
    try {
      const data = await loadReport(controller, history, owner, page, reportId);
      if (!current(controller)) return;
      const window = data.reportId === view?.report?.reportId && retained?.snapshot.reportId === baseline?.snapshot.reportId ? comparisonPage : 1;
      const locationKey = publish(history, owner, data, retained, window);
      if (locationKey === null) return;
      setSavedBaseline(retained); setComparisonPage(window);
      setStored({ binding, locationKey, history, selected: owner, report: data, loading: false, error: '' });
    } catch (failure: unknown) { failed(controller, failure); }
  }
  useEffect(() => {
    if (!navigation || (installed.current?.binding === binding && installed.current.key === requested.key)) return;
    if (!atRequestedLocation()) return;
    installed.current = { binding, key: requested.key };
    binding.active?.abort(); setSavedBaseline(null); setComparisonPage(1);
    if (requested.invalid) {
      setStored({ binding, locationKey: requested.key, history: null, selected: null, report: null, loading: false,
        error: requested.tooLong ? copy.savedAddressTooLong : copy.savedSelectionInvalid });
      return;
    }
    const location = requested.location;
    if (!location) { setStored(null); return; }
    const graphSha256 = location.graphSha256;
    const controller = begin('restore');
    void (async () => {
      const histories = new Map<number, ValidationHistory>();
      async function historyAt(page: number) {
        const cached = histories.get(page);
        if (cached) return cached;
        const data = await loadHistory(controller, page, graphSha256);
        histories.set(page, data); return data;
      }
      const history = await historyAt(location.historyPage);
      const owner = location.selected ? validationLocationOwner(history, location.selected) : null;
      const report = location.selected && owner ? await loadReport(controller, history, owner, location.selected.casePage, location.selected.reportId) : null;
      let saved: Baseline | null = null;
      if (location.baseline) {
        const selected = location.baseline, baselineHistory = await historyAt(selected.historyPage);
        const baselineOwner = validationLocationOwner(baselineHistory, selected);
        const same = location.selected && selected.historyPage === location.selected.historyPage &&
          selected.ownerKind === location.selected.ownerKind && selected.ownerId === location.selected.ownerId &&
          selected.reportId === location.selected.reportId && selected.casePage === location.selected.casePage;
        const baselineReport = same && report ? report : await loadReport(controller, baselineHistory, baselineOwner, selected.casePage, selected.reportId);
        const snapshot = validationComparisonSnapshot(baselineReport, { jobId, runId, graphSha256: location.graphSha256, owner: baselineOwner });
        if (!snapshot) throw new Error('saved baseline unavailable');
        saved = { binding, snapshot, history: baselineHistory, owner: baselineOwner, page: selected.casePage, receipt: receiptOf(baselineReport) };
      }
      if (location.comparisonPage > 1) {
        const snapshot = owner && report ? validationComparisonSnapshot(report, { jobId, runId, graphSha256: location.graphSha256, owner }) : null;
        const result = snapshot && saved ? compareValidationSnapshots(saved.snapshot, snapshot) : null;
        if (!result || result.state !== 'available' || location.comparisonPage > Math.max(1,
          Math.ceil(Math.max(result.newMismatches.length, result.persistentMismatches.length, result.resolvedMismatches.length) / 20))) throw new Error('saved comparison page unavailable');
      }
      if (!current(controller)) return;
      setSavedBaseline(saved); setComparisonPage(location.comparisonPage);
      setStored({ binding, locationKey: requested.key, history, selected: owner, report, loading: false, error: '' });
    })().catch((failure: unknown) => { failed(controller, failure, true); });
    return () => controller.abort();
  }, [binding, navigation !== undefined, requested.key]);
  const history = view?.history, report = view?.report, cases = report?.validationCases, failure = report?.validationFailure, selected = view?.selected;
  const download = useMemo(() => report && history && selected
    ? validationPageDownload(report, { jobId, runId, graphSha256: history.graphSha256, owner: selected }) : null,
  [report, history, selected, jobId, runId]);
  const comparisonSnapshot = useMemo(() => report && history && selected
    ? validationComparisonSnapshot(report, { jobId, runId, graphSha256: history.graphSha256, owner: selected }) : null,
  [report, history, selected, jobId, runId]);
  const loading = view?.loading ?? false;
  const section = useRef<HTMLElement>(null);
  const casesRegion = useRef<HTMLDivElement>(null);
  const readButton = useRef<HTMLButtonElement>(null);
  useTraversalFocus(section, navigation?.search ?? '', () => casesRegion.current ?? readButton.current,
    !loading && (view !== null || (!requested.location && !requested.invalid)));
  const flag = (value: boolean | null) => value === null ? copy.notCompared : value ? copy.matches : copy.differs;
  return <section ref={section} class="retained-cases" aria-labelledby="recorded-validation-title">
    <h2 id="recorded-validation-title">{copy.title}</h2>
    <p>{copy.scope}</p>
    <ValidationAction busy={loading} buttonRef={readButton} onClick={() => { void readHistory(); }}>{copy.read}</ValidationAction>
    {loading && <p role="status">{copy.loading}</p>}
    {view?.error && <p role="alert">{view.error}</p>}
    {history && <>
      <MetadataReceipt kind="validationHistory" receipt={receiptOf(history)} />
      <p>{textMessage(commonCopy.labeledValue, { label: copy.historyState, value: history.state })}</p>
      <ul aria-label={copy.limitations}>{history.limitations.map((text, index) => <li key={index}>{text}</li>)}</ul>
      {history.state === 'recorded' && <>
        <p>{copy.historyPage} {history.page} / {history.totalPages}</p>
        <div class="retained-case-table" role="region" aria-label={copy.owners} tabIndex={0}>
          <table><caption>{copy.owners}</caption><thead><tr>
            <th scope="col">{copy.operation}</th><th scope="col">{copy.candidate}</th><th scope="col">{copy.source}</th><th scope="col">{copy.receipt}</th>
          </tr></thead><tbody>{history.items.map(owner => <tr key={`${owner.ownerKind}:${owner.ownerId}`}>
            <th scope="row">{message(commonCopy.labeledValue, { label: owner.ownerKind, value: <code>{owner.ownerId}</code> })}</th>
            <td><code>{owner.candidateId ?? copy.withheld}</code></td><td><code>{owner.sourceSha256 ?? copy.withheld}</code></td>
            <td>{owner.normalOutcome ?? owner.failureKind ?? copy.notRecorded} <ValidationAction busy={loading} disabled={!owner.canInspect}
              aria-label={textMessage(copy.ownerAction, { action: owner.ownerKind === 'run-failure' ? copy.inspectFailure : copy.inspect, kind: owner.ownerKind, owner: owner.ownerId })}
              onClick={() => { void readCases(history, owner); }}>{owner.ownerKind === 'run-failure' ? copy.inspectFailure : copy.inspect}</ValidationAction></td>
          </tr>)}</tbody></table>
        </div>
        {history.items.length === 0 && <p>{copy.noOwners}</p>}
        <nav aria-label={copy.historyNavigation}>
          <ValidationAction busy={loading} disabled={history.previousPage === null} onClick={() => {
            if (history.previousPage !== null && history.graphSha256 !== null) void readHistory(history.previousPage, history.graphSha256);
          }}>{copy.previousHistory}</ValidationAction>
          <ValidationAction busy={loading} disabled={history.nextPage === null} onClick={() => {
            if (history.nextPage !== null && history.graphSha256 !== null) void readHistory(history.nextPage, history.graphSha256);
          }}>{copy.nextHistory}</ValidationAction>
        </nav>
      </>}
    </>}
    {report && <>
      <MetadataReceipt kind="validationReport" receipt={receiptOf(report)} />
      <p>{textMessage(commonCopy.labeledValue, { label: copy.reportState, value: report.state })}</p>
      <p>{copy.acceptance}</p>
      {report.state === 'available' && (cases || failure) && <>
        <p>{copy.exportScope}</p>
        {download ? <a href={download.href} download={download.filename}>{cases ? copy.exportPage : copy.exportFailure}</a>
          : <p>{copy.exportUnavailable}</p>}
      </>}
      <ul aria-label={copy.reportLimitations}>{report.limitations.map((text, index) => <li key={index}>{text}</li>)}</ul>
      {report.state === 'available' && report.binding.revisionId !== null && (cases || failure) &&
        <ValidationSourceSnapshot key={report.reportId} jobId={jobId} runId={runId} validationRevisionId={report.binding.revisionId}
          sourceSha256={cases?.sourceSha256 ?? failure!.sourceSha256} basePath={basePath} {...(onDeleted && { onDeleted })} />}
      {report.summary && 'result' in report.summary && <dl>
        <dt>{copy.result}</dt><dd>{report.summary.result}</dd><dt>{copy.compared}</dt><dd>{report.summary.casesCompared}</dd>
      </dl>}
      {failure && <section aria-labelledby="validation-failure-title">
        <h3 id="validation-failure-title">{copy.failureTitle}</h3><p>{copy.failureScope}</p>
        <dl><dt>{copy.failureReason}</dt><dd>{failure.reason}</dd><dt>{copy.failurePhase}</dt><dd>{failure.phase}</dd>
          <dt>{copy.source}</dt><dd><code>{failure.sourceSha256}</code></dd><dt>{copy.corpus}</dt><dd><code>{failure.corpusSha256}</code></dd>
          <dt>{copy.inputs}</dt><dd>{failure.inputCount}</dd><dt>{copy.failurePosition}</dt><dd>{failure.inputOrdinal ?? copy.notRecorded}</dd>
          <dt>{copy.reportedPairs}</dt><dd>{failure.reportedCompletedPairs}</dd>
          <dt>{copy.reportedCleanup}</dt><dd>{failure.reportedCleanupVerified ? copy.producerReportsComplete : copy.unverifiedCleanup}</dd>
        </dl>
      </section>}
      {cases ? <>
        <section aria-labelledby="validation-comparison-title">
          <h3 id="validation-comparison-title">{copy.comparisonTitle}</h3><p>{copy.comparisonScope}</p>
          {comparisonSnapshot ? <ValidationAction busy={loading} onClick={() => {
            if (history && selected) {
              const saved = { binding, snapshot: comparisonSnapshot, history, owner: selected, page: cases.page, receipt: receiptOf(report) };
              const locationKey = publish(history, selected, report, saved);
              if (locationKey === null) return;
              setSavedBaseline(saved); setComparisonPage(1);
              setStored(previous => previous ? { ...previous, locationKey } : previous);
            }
          }}>{copy.setComparisonBaseline}</ValidationAction> : <p>{copy.comparisonUnavailable}</p>}
          {baseline && <>
            <MetadataReceipt kind="baseline" receipt={baseline.receipt} />
            <dl><dt>{copy.comparisonBaseline}</dt><dd><code>{textMessage(commonCopy.labeledValue, { label: baseline.snapshot.ownerKind, value: baseline.snapshot.ownerId })}</code></dd>
              <dt>{copy.candidate}</dt><dd><code>{baseline.snapshot.candidateId}</code></dd>
              <dt>{copy.source}</dt><dd><code>{baseline.snapshot.sourceSha256}</code></dd></dl>
            <ValidationAction busy={loading} onClick={() => {
              if (history && selected) {
                const locationKey = publish(history, selected, report, null);
                if (locationKey === null) return;
                setSavedBaseline(null); setComparisonPage(1);
                setStored(previous => previous ? { ...previous, locationKey } : previous);
              }
            }}>{copy.clearComparisonBaseline}</ValidationAction>
            {comparisonSnapshot && <MismatchComparison loading={loading} key={`${baseline.snapshot.reportId}:${comparisonSnapshot.reportId}`}
              first={baseline.snapshot} second={comparisonSnapshot} page={comparisonPage} onPageChange={page => {
                if (history && selected) {
                  const locationKey = publish(history, selected, report, baseline, page);
                  if (locationKey === null) return;
                  setComparisonPage(page); setStored(previous => previous ? { ...previous, locationKey } : previous);
                }
              }} onInspectPage={page => {
                if (history && selected) void readCases(history, selected, page, report.reportId);
              }} onSwap={() => {
                if (!atRequestedLocation()) return;
                if (history && selected) {
                  const saved = { binding, snapshot: comparisonSnapshot, history, owner: selected, page: cases.page, receipt: receiptOf(report) };
                  void readCases(baseline.history, baseline.owner, baseline.page, baseline.snapshot.reportId, saved);
                }
              }} />}
          </>}
        </section>
        <dl><dt>{copy.source}</dt><dd><code>{cases.sourceSha256}</code></dd><dt>{copy.corpus}</dt><dd><code>{cases.corpusSha256}</code></dd>
          <dt>{copy.inputs}</dt><dd>{cases.totalInputs}</dd><dt>{copy.matched}</dt><dd>{cases.matchedInputs ?? copy.notCompared}</dd></dl>
        <p>{copy.casePage} {cases.page} / {cases.totalPages}</p>
        <div ref={casesRegion} class="retained-case-table" role="region" aria-label={copy.cases} tabIndex={0}>
          <table><caption>{copy.cases}</caption><thead><tr><th scope="col">{copy.case}</th><th scope="col">{copy.outcome}</th>
            <th scope="col">{copy.exit}</th><th scope="col">{copy.stdout}</th><th scope="col">{copy.stderr}</th><th scope="col">{copy.previews}</th>
          </tr></thead><tbody>{cases.items.map(item => <tr key={item.caseId}>
            <th scope="row">{message(commonCopy.labeledValue, { label: item.ordinal, value: <code>{item.caseId}</code> })}</th><td>{item.outcome}</td><td>{flag(item.exitCodeMatches)}</td>
            <td>{flag(item.stdoutMatches)}</td><td>{flag(item.stderrMatches)}</td><td>
              <Preview title={copy.originalStdout} value={item.originalStdoutPreview} />
              <Preview title={copy.rebuiltStdout} value={item.rebuiltStdoutPreview} />
              <Preview title={copy.originalStderr} value={item.originalStderrPreview} />
              <Preview title={copy.rebuiltStderr} value={item.rebuiltStderrPreview} />
            </td>
          </tr>)}</tbody></table>
        </div>
        {cases.normalOutcome === 'behavior-checked' && cases.matchedInputs !== cases.totalInputs && <>
          <p>{copy.mismatchScope}</p>
          {cases.firstMismatchPage === undefined ? <p>{copy.mismatchUnavailable}</p> : <nav aria-label={copy.mismatchNavigation}>
            <ValidationAction busy={loading} disabled={cases.firstMismatchPage == null || cases.firstMismatchPage === cases.page} onClick={() => {
              if (history && selected && cases.firstMismatchPage != null) void readCases(history, selected, cases.firstMismatchPage, report.reportId);
            }}>{copy.firstMismatch}</ValidationAction>
            <ValidationAction busy={loading} disabled={cases.previousMismatchPage == null} onClick={() => {
              if (history && selected && cases.previousMismatchPage != null) void readCases(history, selected, cases.previousMismatchPage, report.reportId);
            }}>{copy.previousMismatch}</ValidationAction>
            <ValidationAction busy={loading} disabled={cases.nextMismatchPage == null} onClick={() => {
              if (history && selected && cases.nextMismatchPage != null) void readCases(history, selected, cases.nextMismatchPage, report.reportId);
            }}>{copy.nextMismatch}</ValidationAction>
          </nav>}
        </>}
        <nav aria-label={copy.caseNavigation}>
          <ValidationAction busy={loading} disabled={cases.previousPage === null} onClick={() => {
            if (history && selected && cases.previousPage !== null) void readCases(history, selected, cases.previousPage, report.reportId);
          }}>{copy.previousCases}</ValidationAction>
          <ValidationAction busy={loading} disabled={cases.nextPage === null} onClick={() => {
            if (history && selected && cases.nextPage !== null) void readCases(history, selected, cases.nextPage, report.reportId);
          }}>{copy.nextCases}</ValidationAction>
        </nav>
      </> : !failure && <p>{copy.noCases}</p>}
    </>}
  </section>;
}

function MismatchComparison({ loading, first, second, page, onPageChange, onInspectPage, onSwap }: { loading: boolean; first: ValidationComparisonSnapshot;
  second: ValidationComparisonSnapshot; page: number; onPageChange: (page: number) => void;
  onInspectPage: (page: number) => void; onSwap: () => void }) {
  const result = useMemo(() => compareValidationSnapshots(first, second), [first, second]);
  if (result.state !== 'available') return <p>{result.state === 'same-observation' ? copy.selectComparisonTarget : copy.comparisonIncompatible}</p>;
  const groups = [[copy.newMismatch, result.newMismatches], [copy.persistentMismatch, result.persistentMismatches],
    [copy.resolvedMismatch, result.resolvedMismatches]] as const;
  const pages = Math.max(1, Math.ceil(Math.max(...groups.map(([, ordinals]) => ordinals.length)) / 20));
  return <>
    <p>{textMessage(copy.comparisonFacts, { population: copy.comparisonPopulation, total: second.totalInputs, policy: copy.comparisonPolicy, value: second.comparisonPolicy })}</p>
    <dl>{groups.map(([label, ordinals]) => <div key={label}><dt>{label}</dt><dd>{ordinals.length}</dd></div>)}
      <dt>{copy.matchingBoth}</dt><dd>{result.matched}</dd></dl>
    <p>{textMessage(copy.comparisonWindowText, { window: copy.comparisonWindow, page, pages, ordinals: copy.comparisonOrdinals })}</p>
    <div class="retained-case-table" role="region" aria-label={copy.comparisonDifferences} tabIndex={0}>
      <table><caption>{copy.comparisonDifferences}</caption><thead><tr><th scope="col">{copy.outcome}</th>
        <th scope="col">{copy.caseOrdinal}</th><th scope="col">{copy.inspectSelected}</th></tr></thead><tbody>
        {groups.flatMap(([label, ordinals]) => ordinals.slice((page - 1) * 20, page * 20).map(ordinal => <tr key={`${label}:${ordinal}`}>
          <th scope="row">{label}</th><td>{ordinal}</td><td><ValidationAction busy={loading} onClick={() => { onInspectPage(Math.floor((ordinal - 1) / 20) + 1); }}
            aria-label={textMessage(copy.ordinalAction, { action: copy.inspectSelected, ordinal })}>{copy.inspectSelected}</ValidationAction></td>
        </tr>))}
      </tbody></table>
    </div>
    {groups.every(([, ordinals]) => ordinals.length === 0) && <p>{copy.noComparisonDifferences}</p>}
    <nav aria-label={copy.comparisonNavigation}>
      <ValidationAction busy={loading} disabled={page === 1} onClick={() => { onPageChange(page - 1); }}>{copy.previousComparison}</ValidationAction>
      <ValidationAction busy={loading} disabled={page === pages} onClick={() => { onPageChange(page + 1); }}>{copy.nextComparison}</ValidationAction>
    </nav>
    <ValidationAction busy={loading} onClick={onSwap}>{copy.swapComparison}</ValidationAction>
  </>;
}

function Preview({ title, value }: { title: string; value: ValidationBytePreview | null }) {
  return <details><summary>{title}</summary>{value === null ? <p>{copy.notCompared}</p> : <>
    <p>{textMessage(copy.previewSize, { bytes: copy.bytes, total: value.totalBytes, prefix: copy.prefix, prefixBytes: value.prefixBytes, completeness: value.truncated ? copy.truncated : copy.complete })}</p>
    <pre aria-label={textMessage(copy.previewPart, { title, part: copy.hex })}>{value.hex === '' ? copy.empty : value.hex}</pre>
    <pre aria-label={textMessage(copy.previewPart, { title, part: copy.text })}>{value.text === null ? copy.noText : value.text === '' ? copy.empty : value.text}</pre>
  </>}</details>;
}
