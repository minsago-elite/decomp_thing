import { Fragment } from 'preact';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { ApiClientError, withApiFailureReference } from '../api/client';
import type { Capability, ExecutionLimits, Job, Run, Workflow, WorkflowLaunch as Launch, WorkflowStart } from '../api/generated';
import { runPath } from '../app/paths';
import { launchCopy as copy } from '../copy/launch';
import { jobCopy, prerequisiteCopy, startEligibilityCopy } from '../copy/job';
import { usePrivateTransport } from '../session/PrivateTransport';
import type { BrowserSession, RuntimeSnapshot } from '../session/session';
import { holdFocusThroughTransition, restoreSettledFocus, useDepartingFocus } from '../shared/departingFocus';
import { isDeletedJob } from '../shared/retainMetadata';
import { message, textMessage } from '../shared/messages';
import { launchStartable } from './capabilityFacts';
import { StartCheck, startDecision } from './startControls';
import type { StartControlsView } from './startControls';

type LaunchOption = Capability & { launch: Launch; limits: ExecutionLimits };
type LimitKey = keyof ExecutionLimits;

const order: Workflow[] = ['explore', 'reconstruct', 'build', 'validate', 'repair'];
const workflowLabels = {
  explore: jobCopy.exploration, reconstruct: jobCopy.reconstruction, build: jobCopy.build,
  validate: jobCopy.validation, repair: jobCopy.repair,
} satisfies Record<Workflow, string>;
const modeLabels = { tools: copy.modeTools, agent: copy.modeAgent, 'evidence-only': copy.modeEvidenceOnly } satisfies Record<Launch['mode'], string>;
const toolLabels = {
  sandbox: copy.toolSandbox, ghidra: copy.toolGhidra, 'agent-harness': copy.toolAgentHarness,
  'c-toolchain': copy.toolCToolchain, angr: copy.toolAngr,
} satisfies Record<Launch['requiredTools'][number], string>;
const limitKeys: LimitKey[] = ['wallClockMs', 'idleMs', 'maxOutputBytes', 'maxToolCalls'];
const decimal = /^(?:0|[1-9][0-9]{0,19})$/;
/** Select value of the "choose again" placeholder; `#` is outside the revision identity alphabet. */
const CHOOSE_AGAIN = '#choose-again';

/** Only server-described options with exactly one workflow and explicit default limits can be offered. */
export function launchOptions(runtime: RuntimeSnapshot): LaunchOption[] {
  return runtime.capabilities
    .filter((capability): capability is LaunchOption => capability.launch != null && capability.limits !== null
      && capability.workflows.length === 1)
    .sort((left, right) => order.indexOf(left.workflows[0]!) - order.indexOf(right.workflows[0]!));
}

function limitProblem(key: LimitKey, value: string, ceiling: string, values: Record<LimitKey, string>): string | null {
  const positive = key !== 'maxToolCalls';
  // JavaScript's end anchor can stop before a final line break; require the whole value.
  if (decimal.exec(value)?.[0] !== value || BigInt(value) > BigInt(ceiling) || (positive && BigInt(value) === 0n)) {
    return textMessage(positive ? copy.positiveLimit : copy.invalidLimit, { value: ceiling });
  }
  if (key === 'idleMs' && decimal.exec(values.wallClockMs)?.[0] === values.wallClockMs && BigInt(value) > BigInt(values.wallClockMs)) {
    return copy.idleExceedsWall;
  }
  return null;
}

function failureMessage(failure: unknown): { text: string; refresh: boolean; renew: boolean; recheck?: boolean; unconfirmed?: true } {
  const status = failure instanceof ApiClientError ? failure.status : undefined;
  const code = failure instanceof ApiClientError ? failure.serverCode : undefined;
  const result = (text: string, refresh = false, renew = false) => ({ text: withApiFailureReference(text, failure), refresh, renew });
  if (status === 401 || status === 403) return result(copy.sessionLost);
  if (status === 412) return result(copy.versionConflict, true, true);
  if (status === 409 && code === 'IDEMPOTENCY_CONFLICT') return result(copy.keyConflict, false, true);
  if (status === 409) return result(copy.activeConflict, true, true);
  if (status === 429) return result(copy.atCapacity);
  // A definite refusal for a job this server no longer starts: nothing was recorded, so a later start is a new request.
  if (status === 404 || status === 405 || status === 410) return result(copy.jobUnavailable, true, true);
  if (status === 422 && (code === 'INPUT_REVISION_UNAVAILABLE' || code === 'INPUT_REVISION_REQUIRED')) return result(copy.revisionUnavailable, true, true);
  if (status === 422 || status === 400) return result(copy.invalidConfiguration, true, true);
  if (status === 503 && code === 'CAPABILITY_UNAVAILABLE') {
    const prerequisite = failure instanceof ApiClientError ? failure.startPrerequisite : undefined;
    return prerequisite
      ? { ...result(prerequisiteCopy[prerequisite] ?? copy.capabilityUnavailable, true, true), recheck: true }
      : result(copy.capabilityUnavailable, true, true);
  }
  // A lost or unknown answer may have been recorded; the unchanged intent resends its original key.
  return { ...result(copy.uncertain), unconfirmed: true };
}

/** A started attempt must record exactly the submitted option; absent or null would mean it was not bound. */
function sameSelection(recorded: Run['launchSelection'], submitted: WorkflowStart['launchSelection']): boolean {
  return recorded != null && submitted !== undefined
    && recorded.capabilityId === submitted.capabilityId && recorded.mode === submitted.mode;
}

/** The answer opens only an attempt that records the whole submitted configuration. */
function recordsRequest(run: Run, jobId: string, body: WorkflowStart): boolean {
  return run.jobId === jobId && run.workflow === body.workflow && sameSelection(run.launchSelection, body.launchSelection)
    && run.inputRevisionId === body.inputRevisionId && run.harnessCapabilityId === body.harnessCapabilityId
    && limitKeys.every(key => run.limits[key] === body.limits[key]);
}

interface Revision { id: string; label: string }
interface StartIntent { jobId: string; settings: string; key: string; body: WorkflowStart; version: string; unconfirmed?: boolean }

/** The store retains at most 1024 attempts, so six 200-row pages always reach the oldest one. */
const MAXIMUM_REVISION_PAGES = 6;

function useRevisions(basePath: string, job: Job, needed: boolean, onDeleted: ((failure: unknown) => void) | undefined): {
  revisions: Revision[] | null; failed: boolean; retry: () => void;
} {
  const { client } = usePrivateTransport(basePath);
  const [state, setState] = useState<{ key: string; revisions: Revision[] | null; failed: boolean } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const deleted = useRef(onDeleted); deleted.current = onDeleted;
  const key = `${job.jobId}/${job.version}/${attempt}`;
  useEffect(() => {
    if (!needed) return;
    const controller = new AbortController();
    setState({ key, revisions: null, failed: false });
    void (async () => {
      const revisions: Revision[] = [];
      if (job.acceptedRevisionId) revisions.push({ id: job.acceptedRevisionId, label: textMessage(copy.inputAcceptedRevision, { revision: job.acceptedRevisionId }) });
      // Follow every continuation: a candidate outside the newest page is still a valid repair input.
      let cursor: string | null = null;
      for (let page = 0; page < MAXIMUM_REVISION_PAGES; page += 1) {
        const query = new URLSearchParams({ limit: '200' });
        if (cursor) query.set('cursor', cursor);
        const response = await client.get('runs', `/jobs/${job.jobId}/runs?${query}`, { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (response.data.jobId !== job.jobId) throw new ApiClientError('invalid_response');
        for (const run of response.data.items) {
          if (run.jobId !== job.jobId) throw new ApiClientError('invalid_response');
          if (run.state === 'completed' && run.resultRevisionId && !revisions.some(item => item.id === run.resultRevisionId)) {
            revisions.push({ id: run.resultRevisionId, label: textMessage(copy.inputCandidateRevision, { revision: run.resultRevisionId, run: run.runId }) });
          }
        }
        cursor = response.data.page.nextCursor;
        if (!cursor) { setState({ key, revisions, failed: false }); return; }
      }
      throw new ApiClientError('invalid_response'); // More pages than the store can retain.
    })().catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      setState({ key, revisions: null, failed: true });
      // A deletion tombstone ends the job view rather than offering a retry here.
      if (isDeletedJob(failure)) deleted.current?.(failure);
    });
    return () => { controller.abort(); };
  }, [client, job.jobId, job.acceptedRevisionId, key, needed]);
  const current = state?.key === key ? state : { revisions: null, failed: false };
  return { ...current, retry: () => { setAttempt(value => value + 1); } };
}

function OptionFacts({ option }: { option: LaunchOption }) {
  const { launch } = option;
  return <>
    <p>{launch.executesBinary ? copy.executesBinary : copy.doesNotExecuteBinary}</p>
    <p>{launch.contactsAgent
      ? textMessage(copy.contactsAgent, { version: option.agentContractVersion ?? '?' })
      : copy.doesNotContactAgent}</p>
    {launch.requiredTools.length > 0 && <p>{textMessage(copy.requiredTools, { tools: launch.requiredTools.map(tool => toolLabels[tool]).join(', ') })}</p>}
    {launch.mode === 'evidence-only' && <p>{copy.evidenceOnlyLimitations}</p>}
  </>;
}

/**
 * Capability-driven launch form. Every option, default and bound comes from the last authenticated
 * report; the server revalidates all of them. One intent keeps one idempotency key, so a resend
 * after a lost answer replays rather than starting twice.
 */
export function WorkflowLaunch({ job, runtime, basePath, session, onRefresh, onStarted, onDeleted, startControls }: {
  job: Job; runtime: RuntimeSnapshot; basePath: string; session: Pick<BrowserSession, 'csrf'>;
  /**
   * The server's start checks for this job version (#503). A new start needs a current, settled read that admits
   * the option; only revisions it admits are listed. Without one, options are described but none can start.
   */
  startControls?: StartControlsView;
  onRefresh: () => void; onStarted: (path: string) => void;
  /** A confirmed RESOURCE_GONE tombstone ends the job view (#512); any other failure stays with this form. */
  onDeleted?: (failure: unknown) => void;
}) {
  const { client } = usePrivateTransport(basePath);
  const options = useMemo(() => launchOptions(runtime), [runtime]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const decide = (option: LaunchOption) => startDecision(option, startControls);
  // A choice stays mounted whatever the checks say, so a refusal can move focus before its controls go; only a settled
  // admitting read can start it, and a settled refusal ends it below.
  const selected = options.find(option => option.id === selectedId) ?? null;
  // Only a settled read for this job version admits a start; refreshing facts still explain, but do not admit.
  const checked = startControls?.state === 'ready' && !startControls.refreshing;
  const [limits, setLimits] = useState<Record<LimitKey, string> | null>(null);
  const [inputRevisionId, setInputRevisionId] = useState<string>('');
  /** A settled read withdrew the chosen input: only a new choice by the user clears this, so it is never restored. */
  const [chooseAgain, setChooseAgain] = useState(false);
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState<{ text: string; refresh: boolean; alert: boolean } | null>(null);
  /** The command as first sent: an unchanged resend repeats its key, body and `If-Match` even after a newer observation. */
  const [intent, setIntent] = useState<StartIntent | null>(null);
  const [startedPath, setStartedPath] = useState<string | null>(null);
  const active = useRef<AbortController | null>(null);
  const formVersion = useRef(job.version);
  const clearSelection = () => {
    setSelectedId(null); setLimits(null); setInputRevisionId(''); setChooseAgain(false);
  };
  // A settled read that refuses the chosen option ends that choice, so a later read can never re-select it silently.
  // The refusal is recorded at once; it ends the choice when no request is outstanding, even if a later read admits it.
  const refusedChoice = checked && selectedId !== null && options.some(option => option.id === selectedId && decide(option).kind !== 'ready');
  const [refusedId, setRefusedId] = useState<string | null>(null);
  useLayoutEffect(() => { if (refusedChoice) setRefusedId(selectedId); }, [refusedChoice, selectedId]);
  useLayoutEffect(() => {
    if (refusedId === null || pending) return;
    setRefusedId(null);
    if (refusedId !== selectedId) return;
    // The cleared settings unmount the control that may hold focus; a settlement the request already recorded wins.
    holdFocusThroughTransition(document.activeElement);
    if (!settledFrom.current) settle('heading');
    clearSelection();
  }, [refusedId, pending, selectedId]);
  // The server's ACTIVE_RUN guard when its checks were read; the job's reported status only describes it otherwise.
  const checks = startControls?.state === 'ready' && startControls.controls.options.length > 0 ? startControls.controls : null;
  const jobBusy = checks ? checks.options.some(option => option.reasons.includes('ACTIVE_RUN'))
    : job.status === 'queued' || job.status === 'running';
  const selectedDecision = selected ? decide(selected) : null;
  // A settled read decides the inputs; while the same version is read again, the previous ones stay listed.
  const settledInputs = selectedDecision?.kind === 'ready';
  const currentListing = selectedDecision?.kind === 'ready' ? selectedDecision.option
    : selectedDecision?.kind === 'rereading' && selectedDecision.previous.kind === 'ready' ? selectedDecision.previous.option : null;
  // A refused choice keeps its last listing mounted until the refusal clears it, so focus can leave the selector first.
  const lastListing = useRef<typeof currentListing>(null);
  if (currentListing) lastListing.current = currentListing;
  const refusalComing = refusedChoice || (refusedId !== null && refusedId === selectedId);
  const listingOption = currentListing ?? (refusalComing ? lastListing.current : null);
  const admittedInputs = listingOption?.inputRevisionIds ?? [];
  const { revisions, failed: revisionsFailed, retry: retryRevisions } = useRevisions(basePath, job, selected?.launch.input === 'recorded-required'
    || selected?.launch.input === 'accepted-optional', onDeleted);
  useEffect(() => () => { active.current?.abort(); active.current = null; }, []);
  const section = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const noticeLine = useRef<HTMLParagraphElement>(null);
  const submitControl = useRef<HTMLButtonElement>(null);
  const standaloneResend = useRef<HTMLButtonElement>(null);
  const departingFocus = useDepartingFocus(section);
  /**
   * The control focus departed from when a request settled or the job changed, with the persistent destination that
   * takes focus if that control is gone or stays disabled. Focus the user moved anywhere is left alone.
   */
  const settledFrom = useRef<{ from: Element; fallback: 'notice' | 'heading' | 'input' | 'submit' } | null>(null);
  const inputHeading = useRef<HTMLHeadingElement>(null);
  const settle = (fallback: 'notice' | 'heading' | 'input') => {
    const from = departingFocus();
    settledFrom.current = from && section.current?.contains(from) ? { from, fallback } : null;
  };
  // A reread disables the choices and Start. Without the previous observation it also removes the revision list.
  // Capture those controls before committing the change, while their persistent headings can still receive focus.
  const focused = section.current?.ownerDocument.activeElement;
  if (focused && section.current?.contains(focused) && !settledFrom.current) {
    if (!checked && focused.matches('input[name="workflow-option"], button[type="submit"]')) {
      settledFrom.current = { from: focused, fallback: 'heading' };
    } else if (selected && listingOption === null && focused.id === 'launch-input') {
      settledFrom.current = { from: focused, fallback: formVersion.current === job.version ? 'input' : 'heading' };
    }
  }
  useLayoutEffect(() => {
    const settled = settledFrom.current;
    if (!settled) return;
    // A refusal is about to clear the settings: restoring focus into them now would only lose it when they go.
    if (selectedId !== null && (refusedChoice || refusedId === selectedId)) return;
    settledFrom.current = null;
    // The control stayed mounted and focused: nothing to recover, and the settlement must not pull focus back later.
    if (document.activeElement === settled.from && settled.from.isConnected && !settled.from.matches(':disabled')) return;
    const fallback = { heading: heading.current, input: inputHeading.current, notice: noticeLine.current, submit: submitControl.current }[settled.fallback];
    restoreSettledFocus(settled.from, fallback);
    if (!document.activeElement || document.activeElement === document.body ||
      (document.activeElement === settled.from && settled.from.matches(':disabled'))) fallback?.focus();
  });
  // A newer observation of the same job resets the form, except while a request is outstanding: that command, its key
  // and the navigation to the attempt it records stay alive, and the next start is bound to the newer version.
  useLayoutEffect(() => {
    if (formVersion.current === job.version) return;
    formVersion.current = job.version;
    if (active.current) return;
    if (!settledFrom.current) settle('heading');
    clearSelection();
    if (!intent?.unconfirmed) { setNotice(null); setIntent(null); }
    setStartedPath(null);
  }, [job.version]);

  function choose(option: LaunchOption) {
    if (pending) return;
    setSelectedId(option.id); setLimits({ ...option.limits }); setInputRevisionId(''); setChooseAgain(false); setNotice(null);
  }
  const values = selected && limits ? limits : null;
  const problems = selected && values ? Object.fromEntries(limitKeys.map(key =>
    [key, limitProblem(key, values[key], selected.limits[key], values)])) as Record<LimitKey, string | null> : null;
  // Revisions this form can offer now: recorded by this job, of the option's kind, and admitted by a settled read.
  // Without one nothing is listed or judged, so an unread state never reads as "no revision" or "withdrawn".
  const listed = selected && revisions && listingOption ? revisions.filter(revision =>
    (selected.launch.input === 'recorded-required' || revision.id === job.acceptedRevisionId) && admittedInputs.includes(revision.id)) : null;
  // A settled withdrawal is recorded at once, even while a start is outstanding (that command keeps its own body), and
  // from the settled option's admitted inputs alone, so a history still loading after a version change cannot hide it.
  const withdrawnNow = settledInputs && inputRevisionId !== '' && !admittedInputs.includes(inputRevisionId);
  useLayoutEffect(() => {
    if (!withdrawnNow) return;
    setInputRevisionId(''); setChooseAgain(true);
  }, [withdrawnNow]);
  // The uploaded binary needs no revision list: a settled admitting read is enough, even if history failed to load.
  const inputValid = !chooseAgain && settledInputs
    && (inputRevisionId === '' || (listed?.some(revision => revision.id === inputRevisionId) ?? false));
  const inputMissing = selected?.launch.input === 'recorded-required' && inputRevisionId === '';
  const body: WorkflowStart | null = selected && selectedDecision?.kind === 'ready' && values && problems && limitKeys.every(key => problems[key] === null)
    && (selected.launch.input === 'none' || (!inputMissing && inputValid)) ? {
    workflow: selected.workflows[0]!, inputRevisionId: inputRevisionId === '' ? null : inputRevisionId,
    harnessCapabilityId: selected.launch.harnessCapabilityId,
    // The exact option the user chose; the server refuses rather than substitute another one.
    launchSelection: { capabilityId: selected.id, mode: selected.launch.mode },
    limits: selected.launch.limitsAdjustable ? { ...values } : { ...selected.limits },
  } : null;
  // The chosen settings alone: a newer job version observed while a command was outstanding is not a new intent.
  const settings = body ? JSON.stringify([job.jobId, body]) : null;
  const unconfirmed = !pending && intent?.unconfirmed && intent.jobId === job.jobId ? intent : null;
  const resendInForm = unconfirmed !== null && unconfirmed.settings === settings && !jobBusy && checked;
  const retryOriginal = resendInForm ? null : unconfirmed;
  // The controls reread can move Resend into the form without a user action.
  if (resendInForm && focused && focused === standaloneResend.current && !settledFrom.current) {
    settledFrom.current = { from: focused, fallback: 'submit' };
  }

  async function submit(event: Event) {
    event.preventDefault();
    if (!body || !settings || pending || active.current || jobBusy || !checked) return;
    const command = intent?.settings === settings ? intent
      : { jobId: job.jobId, settings, key: crypto.randomUUID().replaceAll('-', ''), body, version: job.version };
    await send(command);
  }

  async function send(command: StartIntent) {
    if (pending || active.current || command.jobId !== job.jobId) return;
    if (command.unconfirmed) settle('notice');
    const csrfToken = session.csrf();
    if (!csrfToken) { setNotice({ text: copy.sessionLost, refresh: false, alert: true }); return; }
    setIntent(command);
    const { key, body: sent, version } = command;
    const controller = new AbortController(); active.current = controller;
    setPending(true); setNotice({ text: copy.starting, refresh: false, alert: false });
    try {
      const response = await client.post('run', `/jobs/${job.jobId}/runs`, 'workflowStartRequest', sent, {
        csrfToken, ifMatch: `"${version}"`, idempotencyKey: key, signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      const run: Run = response.data;
      if (!recordsRequest(run, job.jobId, sent)) {
        settle('notice');
        setIntent({ ...command, unconfirmed: true });
        setNotice({ text: copy.recordedMismatch, refresh: false, alert: true });
        return;
      }
      // The accepted attempt resolves the uncertainty. Retain the key while navigation is pending.
      setIntent({ ...command, unconfirmed: false });
      const path = runPath(basePath, job.jobId, run.runId);
      setNotice({ text: textMessage(copy.startedOpening, { run: run.runId }), refresh: false, alert: false });
      setStartedPath(path);
      onStarted(path);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (onDeleted && isDeletedJob(failure)) { setIntent(null); onDeleted(failure); return; }
      const result = failureMessage(failure);
      if (result.renew) setIntent(null);
      else if (result.unconfirmed) setIntent({ ...command, unconfirmed: true });
      const refusedSelection = sent.launchSelection?.capabilityId === selectedId;
      settle('notice');
      setNotice({
        text: result.recheck && !refusedSelection ? textMessage(copy.originalRefused, { reason: result.text }) : result.text,
        refresh: result.refresh, alert: true,
      });
      if (result.recheck) {
        if (refusedSelection) clearSelection();
        startControls?.retry();
      }
    } finally {
      if (active.current === controller) { active.current = null; setPending(false); }
    }
  }

  if (options.length === 0) return <section aria-labelledby="workflow-launch-title">
    <h3 id="workflow-launch-title">{copy.startAWorkflow}</h3>
    <p>{copy.noLaunchOptions}</p>
  </section>;
  return <section aria-labelledby="workflow-launch-title" ref={section}>
    <h3 id="workflow-launch-title" ref={heading} tabIndex={-1}>{copy.startAWorkflow}</h3>
    <p>{copy.launchIntroduction}</p>
    {jobBusy && <p role="note">{copy.activeAttempt} {job.latestRunId && <a href={runPath(basePath, job.jobId, job.latestRunId)}>{copy.openActiveAttempt}</a>}</p>}
    <form class="workflow-launch" onSubmit={event => { void submit(event); }} aria-busy={pending}>
      <fieldset disabled={pending}>
        <legend>{copy.workflowOption}</legend>
        {options.map(option => {
          const id = `launch-${option.id}`;
          const reported = launchStartable(option);
          const decision = decide(option);
          const ready = decision.kind === 'ready';
          return <div class="launch-option" key={option.id}>
            <input type="radio" name="workflow-option" id={id} value={option.id} disabled={!ready}
              checked={selected?.id === option.id} aria-describedby={`${id}-facts`} onChange={() => { choose(option); }} />
            <label for={id}>{textMessage(copy.optionLabel, { workflow: workflowLabels[option.workflows[0]!], mode: modeLabels[option.launch.mode] })}</label>
            <div id={`${id}-facts`} class="launch-facts">
              <p>{message(copy.optionState, { state: <code>{option.state}</code> })}</p>
              {/* With server facts, they explain the option once; the session report explains it only without them. */}
              {decision.kind === 'unchecked' ? <>
                {reported && option.state !== 'supported' && <p>{copy.checkedAtStart}</p>}
                {!reported && <p>{option.message ? textMessage(copy.optionUnavailable, { reason: option.message }) : copy.optionUnavailableWithoutReason}
                  {option.reasonCode && <> <code>{option.reasonCode}</code></>}</p>}
              </> : <StartCheck decision={decision} brief={jobBusy ? ['ACTIVE_RUN'] : []} />}
              <OptionFacts option={option} />
            </div>
          </div>;
        })}
      </fieldset>
      {!selected ? <p>{copy.selectAnOption}</p> : values && problems && <fieldset disabled={pending}>
        <legend>{copy.settings}</legend>
        <h4 ref={inputHeading} tabIndex={-1}>{copy.inputRevision}</h4>
        {selected.launch.input === 'none' ? <p>{copy.inputNone}</p> : <>
          {selected.launch.input === 'recorded-required' && <p id="launch-input-help">{copy.inputRequired}</p>}
          {revisions === null && !revisionsFailed && <p role="status">{copy.loadingRevisions}</p>}
          {revisionsFailed && <>
            <p role="alert">{copy.revisionsUnavailable}</p>
            {/* Retrying removes this button; focus lands on the section heading rather than the document. */}
            <button type="button" onClick={() => { settle('input'); retryRevisions(); }}>{copy.retryRevisions}</button>
          </>}
          {revisions !== null && listed === null && <p>{startEligibilityCopy.inputAwaitingChecks}</p>}
          {listed !== null && selected.launch.input === 'recorded-required' && listed.length === 0 && <p>{copy.noRecordedRevisions}</p>}
          {listed !== null && (listed.length > 0 || selected.launch.input === 'accepted-optional') && <>
            <label for="launch-input">{copy.inputRevision}</label>
            <select id="launch-input" value={chooseAgain ? CHOOSE_AGAIN : inputRevisionId} required={selected.launch.input === 'recorded-required'}
              aria-describedby={[selected.launch.input === 'recorded-required' ? 'launch-input-help' : '', chooseAgain ? 'launch-input-withdrawn' : '']
                .filter(Boolean).join(' ') || undefined}
              aria-invalid={chooseAgain ? 'true' : undefined}
              onChange={event => { setInputRevisionId(event.currentTarget.value); setChooseAgain(false); }}>
              {chooseAgain && <option value={CHOOSE_AGAIN} disabled>{copy.chooseAgain}</option>}
              {selected.launch.input === 'recorded-required' ? <option value="">{copy.chooseRevision}</option> : <option value="">{copy.inputUploaded}</option>}
              {listed.map(revision => <option key={revision.id} value={revision.id}>{revision.label}</option>)}
            </select>
            {chooseAgain && <p id="launch-input-withdrawn" class="field-error">{listed.length > 0 ? copy.revisionWithdrawn : copy.revisionWithdrawnNone}</p>}
          </>}
        </>}
        <h4>{copy.limits}</h4>
        <p>{selected.launch.limitsAdjustable ? copy.limitsAdjustable : copy.limitsFixed}</p>
        {selected.launch.limitsAdjustable ? limitKeys.map(key => <div class="launch-limit" key={key}>
          <label for={`launch-${key}`}>{copy[key]}</label>
          <input id={`launch-${key}`} type="text" inputMode="numeric" autoComplete="off" value={values[key]}
            aria-invalid={problems[key] ? 'true' : undefined} aria-describedby={`launch-${key}-help`}
            onInput={event => { const next = event.currentTarget.value; setLimits(previous => previous && { ...previous, [key]: next }); }} />
          <p id={`launch-${key}-help`} class={problems[key] ? 'field-error' : undefined}>
            {problems[key] ?? textMessage(copy.atMost, { value: selected.limits[key] })}</p>
        </div>) : <dl class="job-facts">
          {limitKeys.map(key => <Fragment key={key}><dt>{copy[key]}</dt><dd><code>{selected.limits[key]}</code></dd></Fragment>)}
        </dl>}
      </fieldset>}
      {body && <section aria-labelledby="launch-summary-title" class="launch-summary">
        <h4 id="launch-summary-title">{copy.summary}</h4>
        <p>{copy.summaryIntroduction}</p>
        <dl class="job-facts">
          <dt>{copy.summaryWorkflow}</dt><dd><code>{body.workflow}</code></dd>
          <dt>{copy.summaryOption}</dt><dd><code>{selected?.id}</code></dd>
          <dt>{copy.summaryMode}</dt><dd><code>{body.launchSelection?.mode}</code></dd>
          <dt>{copy.summaryHarness}</dt><dd>{body.harnessCapabilityId ? <code>{body.harnessCapabilityId}</code> : copy.summaryNoHarness}</dd>
          <dt>{copy.summaryInput}</dt><dd>{body.inputRevisionId ? <code>{body.inputRevisionId}</code> : copy.inputUploaded}</dd>
          <dt>{copy.summaryLimits}</dt><dd>{textMessage(copy.summaryLimitValues, { wall: body.limits.wallClockMs, idle: body.limits.idleMs,
            output: body.limits.maxOutputBytes, tools: body.limits.maxToolCalls })}</dd>
        </dl>
      </section>}
      {!checked && <p>{startEligibilityCopy.formUnchecked}</p>}
      <button type="submit" ref={submitControl} disabled={!body || pending || jobBusy || !checked}>
        {resendInForm ? copy.retryOriginalStart
          : textMessage(copy.start, { workflow: selected ? workflowLabels[selected.workflows[0]!] : copy.workflowOption })}</button>
    </form>
    <div>
      {/* Keyed by role so a refusal inserts a fresh alert instead of retagging the status line. */}
      {notice && <p key={notice.alert ? 'alert' : 'status'} role={notice.alert ? 'alert' : 'status'} ref={noticeLine} tabIndex={-1}>{notice.text}</p>}
      {notice?.refresh && <button type="button" onClick={onRefresh}>{copy.refreshJob}</button>}
      {retryOriginal && <button type="button" ref={standaloneResend} disabled={pending} onClick={() => { void send(retryOriginal); }}>
        {copy.retryOriginalStart}</button>}
      {startedPath && <a href={startedPath}>{copy.openStartedAttempt}</a>}
    </div>
  </section>;
}
