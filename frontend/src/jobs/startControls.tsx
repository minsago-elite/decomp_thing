import { useEffect, useRef, useState } from 'preact/hooks';
import { ApiClientError } from '../api/client';
import type { Capability, Job, WorkflowStartControls, WorkflowStartOption } from '../api/generated';
import { prerequisiteCopy, startEligibilityCopy as copy, startReasonCopy } from '../copy/job';
import { usePrivateTransport } from '../session/PrivateTransport';
import { message, textMessage } from '../shared/messages';
import { isDeletedJob } from '../shared/retainMetadata';
import { launchStartable } from './capabilityFacts';

/**
 * The server's start checks for one observed job version. Only `ready` carries facts. `refreshing` keeps the last
 * facts for the same job version on screen while a newer read is in flight; they explain, but do not admit a start.
 * `failureCode` is the server's refusal of the read itself, when it gave one.
 */
export type StartControlsView =
  | { state: 'reading'; retry: () => void }
  | { state: 'ready'; controls: WorkflowStartControls; refreshing: boolean; retry: () => void }
  | { state: 'stale'; retry: () => void }
  | { state: 'failed'; failureCode: string | null; retry: () => void };

/**
 * Reads `GET J/start-controls` once per applied job observation. It is a read-only projection: it never starts
 * a probe or work. Controls computed for another job version are stale and offer no facts.
 */
export function useStartControls(basePath: string, job: Pick<Job, 'jobId' | 'version'> | undefined, observation: number,
  onDeleted?: (failure: unknown) => void): StartControlsView {
  const { client } = usePrivateTransport(basePath);
  const [attempt, setAttempt] = useState(0);
  const jobId = job?.jobId; const version = job?.version;
  const key = job ? `${job.jobId}/${job.version}/${observation}/${attempt}` : null;
  const [state, setState] = useState<{ key: string; controls: WorkflowStartControls | null; failed: string | null | false } | null>(null);
  // The last settled facts, so a newer read of the same job version does not make its explanations flicker away.
  const [last, setLast] = useState<WorkflowStartControls | null>(null);
  const deleted = useRef(onDeleted); deleted.current = onDeleted;
  useEffect(() => {
    if (key === null || jobId === undefined) return;
    const controller = new AbortController();
    setState({ key, controls: null, failed: false });
    void client.get('workflowStartControls', `/jobs/${jobId}/start-controls`, { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      if (response.data.jobId !== jobId) throw new ApiClientError('invalid_response');
      setState({ key, controls: response.data, failed: false });
      setLast(response.data);
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      setState({ key, controls: null, failed: failure instanceof ApiClientError ? failure.serverCode ?? null : null });
      setLast(null);
      if (isDeletedJob(failure)) deleted.current?.(failure);
    });
    return () => { controller.abort(); };
  }, [client, jobId, key]);
  const retry = () => { setAttempt(value => value + 1); };
  const current = state?.key === key ? state : null;
  if (!current || (!current.controls && current.failed === false)) {
    return last && last.jobId === jobId && last.jobVersion === version
      ? { state: 'ready', controls: last, refreshing: true, retry } : { state: 'reading', retry };
  }
  if (!current.controls) return { state: 'failed', failureCode: current.failed || null, retry };
  if (current.controls.jobVersion !== version) return { state: 'stale', retry };
  return { state: 'ready', controls: current.controls, refreshing: false, retry };
}

/**
 * The one start decision for an option, shared by the overview summary, its report row and the start form.
 * Only `ready` may be started; every other kind explains why not.
 */
export type StartDecision =
  /** No current server facts: nothing can start until they are read. */
  | { kind: 'unchecked' }
  /** The server's checks name no entry for this option on this job. */
  | { kind: 'unreported' }
  | { kind: 'refused'; option: WorkflowStartOption }
  /** The server found nothing missing, but the session's runtime report still says the option is not ready. */
  | { kind: 'runtimeOlder'; option: WorkflowStartOption; observed: boolean }
  /** [observed] is false when the server had no current readiness observation and checks runtime prerequisites at start. */
  | { kind: 'ready'; option: WorkflowStartOption; observed: boolean }
  /** The same job version is being read again: the previous result explains, but nothing can start until it settles. */
  | { kind: 'rereading'; previous: SettledDecision };

type SettledDecision = Exclude<StartDecision, { kind: 'unchecked' | 'rereading' }>;

/** An omitted readinessObserved (an older v1 server) means definite facts, as before the field existed. */
export function startDecision(capability: Pick<Capability, 'id' | 'state' | 'reasonCode' | 'launch' | 'workflows'>,
  view: StartControlsView | undefined): StartDecision {
  if (view?.state !== 'ready') return { kind: 'unchecked' };
  const option = view.controls.options.find(entry => entry.capabilityId === capability.id
    && capability.workflows.length === 1 && entry.workflow === capability.workflows[0]
    && entry.harnessCapabilityId === capability.launch?.harnessCapabilityId);
  const settled: SettledDecision = !option ? { kind: 'unreported' } : !option.available ? { kind: 'refused', option }
    : !launchStartable(capability) ? { kind: 'runtimeOlder', option, observed: view.controls.readinessObserved !== false }
    : { kind: 'ready', option, observed: view.controls.readinessObserved !== false };
  return view.refreshing ? { kind: 'rereading', previous: settled } : settled;
}

/** The server's entry behind a decision, including the previous one while the same version is read again. */
export function decisionOption(decision: StartDecision): WorkflowStartOption | null {
  const settled = decision.kind === 'rereading' ? decision.previous : decision;
  return settled.kind === 'refused' || settled.kind === 'runtimeOlder' || settled.kind === 'ready' ? settled.option : null;
}

/**
 * Plain explanation of one reason; a code outside the known vocabulary is named, never guessed at. A known
 * prerequisite code has its own explanation; any other uses the server's fixed sentence in a generic template.
 * The code follows for diagnostics unless the surrounding report already shows that same code.
 */
export function StartReason({ reason, option, shownCode, brief = [] }: {
  reason: string; option: WorkflowStartOption; shownCode?: string | null | undefined; brief?: readonly string[] | undefined;
}) {
  if (reason === 'ACTIVE_RUN' && brief.includes(reason)) return <>{copy.activeRunBrief}</>;
  if (reason === 'WORKFLOW_PREREQUISITE_UNAVAILABLE' && option.prerequisite) {
    const { reasonCode, unknown, message: text } = option.prerequisite;
    const code = reasonCode === shownCode ? null : <> (<code>{reasonCode}</code>)</>;
    const known = prerequisiteCopy[reasonCode];
    if (known) return <>{known}{code}</>;
    return <>{textMessage(unknown ? copy.prerequisiteUncheckedShown : copy.prerequisiteUnavailableShown, { message: text })}{code}</>;
  }
  const text = startReasonCopy[reason];
  return <>{text ?? message(copy.unknownReason, { reason: <code>{reason}</code> })}</>;
}

/**
 * One option's start decision in plain language, listing every server reason. [brief] names reasons the surrounding
 * view already explains once (the form's active-attempt note); they are listed with a short pointer to it.
 */
export function StartCheck({ decision, brief = [], shownCode = null }: { decision: StartDecision; brief?: readonly string[]; shownCode?: string | null }) {
  switch (decision.kind) {
    case 'unchecked': return null;
    case 'rereading': return <div>
      <p>{copy.previousResult}</p>
      {decision.previous.kind === 'ready' ? <p>{copy.previousCanStart}</p>
        : <StartCheck decision={decision.previous} brief={brief} shownCode={shownCode} />}
    </div>;
    case 'unreported': return <p>{copy.notReported}</p>;
    case 'runtimeOlder': return <p>{decision.observed ? copy.runtimeOlder : copy.runtimeUnobserved}</p>;
    case 'ready': return <p>{!decision.option.checkedAtStart ? copy.canStart : decision.observed ? copy.checkedAtStart : copy.checkedAtStartRuntime}</p>;
    case 'refused': return <div>
      <p>{copy.cannotStart}</p>
      <ul>
        {decision.option.reasons.map(reason => <li key={reason}>
          <StartReason reason={reason} option={decision.option} shownCode={shownCode} brief={brief} />
        </li>)}
      </ul>
    </div>;
  }
}

function statusText(view: StartControlsView): string {
  switch (view.state) {
    case 'reading': return copy.reading;
    case 'ready': return view.refreshing ? copy.refreshing : view.controls.readinessObserved !== false ? copy.read : copy.readUnobserved;
    case 'stale': return copy.stale;
    case 'failed': {
      const reason = view.failureCode ? startReasonCopy[view.failureCode] : undefined;
      return reason ? `${copy.failed} ${reason}` : copy.failed;
    }
  }
}

/**
 * Section-level status of the read: one persistent status line whose text changes in place, so each settled read is
 * announced once. Retrying removes its button, so focus moves to that line rather than to the document.
 */
export function StartControlsStatus({ view }: { view: StartControlsView }) {
  const line = useRef<HTMLParagraphElement>(null);
  return <div>
    <p ref={line} role="status" tabIndex={-1}>{statusText(view)}</p>
    {view.state === 'failed' && <button type="button" onClick={() => { line.current?.focus(); view.retry(); }}>{copy.retry}</button>}
  </div>;
}
