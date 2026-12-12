import { Fragment } from 'preact';
import type { Capability, Job, Workflow } from '../api/generated';
import { jobCopy as copy, startEligibilityCopy } from '../copy/job';
import type { RuntimeSnapshot } from '../session/session';
import { message } from '../shared/messages';
import { StateMark, capabilityTone } from '../shared/StateMark';
import { launchStartable, reportedCapabilityFacts } from './capabilityFacts';
import { StartCheck, StartControlsStatus, decisionOption, startDecision } from './startControls';
import type { StartControlsView, StartDecision } from './startControls';

import { MetadataReceipt } from '../shared/MetadataReceipt';
import type { ReceiptTime } from '../shared/receiptTime';

const workflows = ['explore', 'reconstruct', 'build', 'validate', 'repair'] as const;
const labels = {
  explore: copy.exploration,
  reconstruct: copy.reconstruction,
  build: copy.build,
  validate: copy.validation,
  repair: copy.repair,
} satisfies Record<Workflow, string>;

type JobFacts = Pick<Job, 'acceptedRevisionId'>;

function CapabilityReport({ capability, job, attemptHistory, startControls }: {
  capability: Capability; job?: JobFacts | undefined; attemptHistory?: string | undefined; startControls?: StartControlsView | undefined;
}) {
  const decision = job && capability.launch && startControls ? startDecision(capability, startControls) : null;
  // Current server facts decide the input guidance; the history-based advice stays for when they are unavailable.
  const admitted = decision ? decisionOption(decision)?.inputRevisionIds ?? null : null;
  return <li>
    <p class="capability-heading">{message(copy.capabilityReport, {
      identity: <code>{capability.id}</code>, state: <StateMark tone={capabilityTone(capability.state)}>{capability.state}</StateMark>,
    })}</p>
    {capability.message && <p>{capability.message}</p>}
    {capability.reasonCode && <p>{message(copy.capabilityReason, {
      reason: <code>{capability.reasonCode}</code>,
    })}</p>}
    <dl class="job-facts">
      {reportedCapabilityFacts(capability).map(fact => <Fragment key={fact.key}>
        <dt>{fact.label}</dt><dd>{fact.value}</dd>
      </Fragment>)}
      {job && capability.launch && <>
        <dt>{copy.launchRequiredTools}</dt>
        <dd>{capability.launch.requiredTools.join(', ') || copy.launchNoRequiredTools}</dd>
        <dt>{copy.launchRecordedInput}</dt>
        <dd>{admitted ? admittedInput(capability.launch.input, admitted) : <>{inputPrerequisite(capability.launch.input, job)}
          {capability.launch.input === 'recorded-required' && <> {message(copy.launchInputAttemptResult, {
            history: attemptHistory ? <a href={attemptHistory}>{copy.launchInputAttemptHistory}</a> : copy.launchInputAttemptHistory,
          })} {copy.launchInputRetainedSource}</>}</>}</dd>
      </>}
      {decision && decision.kind !== 'unchecked' && <>
        <dt>{startEligibilityCopy.forThisJob}</dt>
        <dd><StartCheck decision={decision} shownCode={capability.reasonCode} /></dd>
      </>}
    </dl>
    {job && !capability.launch && <p>{copy.launchIntentNotReported}</p>}
  </li>;
}

function admittedInput(input: NonNullable<Capability['launch']>['input'], revisions: readonly string[]) {
  const listed = revisions.map((revision, index) => <Fragment key={revision}>{index > 0 && startEligibilityCopy.listSeparator}<code>{revision}</code></Fragment>);
  switch (input) {
    case 'none': return copy.launchInputNone;
    case 'accepted-optional': return revisions[0]
      ? message(startEligibilityCopy.inputOptionalAdmitted, { revision: <code>{revisions[0]}</code> }) : startEligibilityCopy.inputOptionalNone;
    case 'recorded-required': return revisions.length > 0
      ? message(startEligibilityCopy.inputRequiredAdmitted, { revisions: <>{listed}</> }) : startEligibilityCopy.inputRequiredNone;
  }
}

function inputPrerequisite(input: NonNullable<Capability['launch']>['input'], job: JobFacts) {
  const revision = job.acceptedRevisionId;
  switch (input) {
    case 'none': return copy.launchInputNone;
    case 'accepted-optional': return revision
      ? message(copy.launchInputOptionalPresent, { revision: <code>{revision}</code> }) : copy.launchInputOptionalAbsent;
    case 'recorded-required': return revision
      ? message(copy.launchInputRequiredPresent, { revision: <code>{revision}</code> })
      : copy.launchInputRequiredAbsent;
  }
}

/** Display the last authenticated report. It neither admits work nor selects a harness; the start form does. */
export function WorkflowAvailability({ runtime, receipt, job, attemptHistory, startControls }: {
  runtime: RuntimeSnapshot; receipt?: ReceiptTime; job?: JobFacts;
  /** The server's start checks for this job (#503); without them only reported capability states are shown. */
  startControls?: StartControlsView;
  /** Existing attempt-history route. Each listed attempt's page shows its Result revision. */
  attemptHistory?: string;
}) {
  const generalCapabilities = runtime.capabilities.filter(capability => capability.workflows.length === 0);
  return <section aria-labelledby="job-workflow-availability-title">
    <h3 id="job-workflow-availability-title">{copy.workflowAvailabilityForThisJob}</h3>
    <p>{message(copy.reportedReadiness, { readiness: <code>{runtime.readiness}</code> })}</p>
    <p>{copy.capabilitiesAreTheLastSessionReport}</p>
    <MetadataReceipt kind="runtime" receipt={receipt} />
    <p>{job ? copy.launchJobRecordAge : copy.jobPrerequisitesNotReported}</p>
    <p>{copy.capabilityLimitsBoundary}</p>
    {job && startControls && <StartControlsStatus view={startControls} />}
    {generalCapabilities.length > 0 && <section aria-labelledby="job-general-capabilities-title">
      <h4 id="job-general-capabilities-title">{copy.generalCapabilityReports}</h4>
      <p>{copy.capabilitiesWithoutWorkflow}</p>
      <ul class="capability-reports" aria-label={copy.generalCapabilityReports}>
        {generalCapabilities.map(capability => <CapabilityReport key={capability.id} capability={capability} />)}
      </ul>
    </section>}
    <ul class="availability-list" aria-label={copy.workflowAvailability}>
      {workflows.map(workflow => {
        const capabilities = runtime.capabilities.filter(capability => capability.workflows.includes(workflow));
        const launchable = capabilities.filter(capability => capability.launch != null);
        // One decision per option, shared with each report row and the start form.
        const decisions: StartDecision[] | null = job && startControls ? launchable.map(capability => startDecision(capability, startControls)) : null;
        return <li key={workflow}>
          <h4>{labels[workflow]}</h4>
          <div>
            {launchable.length === 0 ? <p><StateMark tone="blocked">{copy.startUnavailable}</StateMark></p>
              : decisions?.some(decision => decision.kind === 'rereading') ? <p><StateMark tone="pending">{startEligibilityCopy.workflowRereading}</StateMark></p>
              : decisions?.some(decision => decision.kind === 'ready') ? <p><StateMark tone="settled">{startEligibilityCopy.workflowReady}</StateMark></p>
              : decisions?.some(decision => decision.kind === 'runtimeOlder') ? <p><StateMark tone="unknown">{
                decisions.some(decision => decision.kind === 'runtimeOlder' && decision.observed)
                  ? startEligibilityCopy.workflowRuntimeOlder : startEligibilityCopy.workflowRuntimeUnobserved}</StateMark></p>
              : decisions && startControls?.state !== 'ready' ? <p><StateMark tone="unknown">{startEligibilityCopy.workflowUnchecked}</StateMark></p>
              : decisions ? <p><StateMark tone="blocked">{startEligibilityCopy.workflowBlocked}</StateMark></p>
              : launchable.some(launchStartable) ? <p><StateMark tone="settled">{copy.startReady}</StateMark></p>
              : <p><StateMark tone="blocked">{copy.startNotReady}</StateMark></p>}
            {capabilities.length === 0 ? <p>{copy.noCapabilityForThisWorkflow}</p> : <ul class="capability-reports">
              {capabilities.map(capability => <CapabilityReport key={capability.id} capability={capability} job={job} attemptHistory={attemptHistory}
                startControls={startControls} />)}
            </ul>}
          </div>
        </li>;
      })}
    </ul>
  </section>;
}
