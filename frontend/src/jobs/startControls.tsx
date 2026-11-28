import { useEffect, useRef, useState } from 'preact/hooks';
import { ApiClientError } from '../api/client';
import type { Job, WorkflowStartControls, WorkflowStartOption } from '../api/generated';
import { startEligibilityCopy as copy, startReasonCopy } from '../copy/job';
import { usePrivateTransport } from '../session/PrivateTransport';
import { message } from '../shared/messages';
import { isDeletedJob } from '../shared/retainMetadata';

/**
 * The server's start checks for one observed job version. Only `ready` carries facts; every other state leaves
 * the views on their capability-report behaviour, and the start command still re-checks every guard.
 */
export type StartControlsView =
  | { state: 'reading'; retry: () => void }
  | { state: 'ready'; controls: WorkflowStartControls; retry: () => void }
  | { state: 'stale'; retry: () => void }
  | { state: 'failed'; retry: () => void };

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
  const [state, setState] = useState<{ key: string; controls: WorkflowStartControls | null; failed: boolean } | null>(null);
  const deleted = useRef(onDeleted); deleted.current = onDeleted;
  useEffect(() => {
    if (key === null || jobId === undefined) return;
    const controller = new AbortController();
    setState({ key, controls: null, failed: false });
    void client.get('workflowStartControls', `/jobs/${jobId}/start-controls`, { signal: controller.signal }).then(response => {
      if (controller.signal.aborted) return;
      if (response.data.jobId !== jobId) throw new ApiClientError('invalid_response');
      setState({ key, controls: response.data, failed: false });
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      setState({ key, controls: null, failed: true });
      if (isDeletedJob(failure)) deleted.current?.(failure);
    });
    return () => { controller.abort(); };
  }, [client, jobId, key]);
  const retry = () => { setAttempt(value => value + 1); };
  const current = state?.key === key ? state : null;
  if (!current || (!current.controls && !current.failed)) return { state: 'reading', retry };
  if (!current.controls) return { state: 'failed', retry };
  if (current.controls.jobVersion !== version) return { state: 'stale', retry };
  return { state: 'ready', controls: current.controls, retry };
}

/** The server's entry for one capability, or undefined when the facts are absent or name no such option. */
export function startOption(view: StartControlsView | undefined, capabilityId: string): WorkflowStartOption | undefined {
  return view?.state === 'ready' ? view.controls.options.find(option => option.capabilityId === capabilityId) : undefined;
}

/** True only when server facts are present and say this option would be refused. */
export function startRefused(view: StartControlsView | undefined, capabilityId: string): boolean {
  return view?.state === 'ready' && startOption(view, capabilityId)?.available !== true;
}

/** Plain explanation of one reason; a code outside the known vocabulary is named, never guessed at. */
export function StartReason({ reason, option }: { reason: string; option: WorkflowStartOption }) {
  if (reason === 'WORKFLOW_PREREQUISITE_UNAVAILABLE' && option.prerequisite) {
    return <>{message(option.prerequisite.unknown ? copy.prerequisiteUnchecked : copy.prerequisiteUnavailable,
      { reason: <code>{option.prerequisite.reasonCode}</code> })}</>;
  }
  const text = startReasonCopy[reason];
  return <>{text ?? message(copy.unknownReason, { reason: <code>{reason}</code> })}</>;
}

/** One option's start checks: whether it can start now, and otherwise every missing prerequisite. */
export function StartCheck({ option, id }: { option: WorkflowStartOption | undefined; id?: string }) {
  if (!option) return <p id={id}>{copy.notReported}</p>;
  if (option.available) return <p id={id}>{option.checkedAtStart ? copy.checkedAtStart : copy.canStart}</p>;
  return <div id={id}>
    <p>{copy.cannotStart}</p>
    <ul class="start-reasons">
      {option.reasons.map(reason => <li key={reason}><StartReason reason={reason} option={option} /></li>)}
    </ul>
  </div>;
}

/**
 * Section-level status of the read; failures are explained in place rather than announced as alerts. The wrapper
 * persists across states and takes focus on retry, so removing the retry button never drops focus to the document.
 */
export function StartControlsStatus({ view }: { view: StartControlsView }) {
  const wrapper = useRef<HTMLDivElement>(null);
  return <div ref={wrapper} tabIndex={-1} class="start-controls-status">
    {view.state === 'reading' ? <p role="status">{copy.reading}</p>
      : view.state === 'ready' ? <p>{copy.read}</p>
      : view.state === 'stale' ? <p>{copy.stale}</p>
      : <>
        <p>{copy.failed}</p>
        <button type="button" onClick={() => { wrapper.current?.focus(); view.retry(); }}>{copy.retry}</button>
      </>}
  </div>;
}
