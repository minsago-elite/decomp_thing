import { expect, it } from 'vitest';
import { runCopy as attemptCopy } from '../src/copy/attempt';
import { runHistoryCopy } from '../src/copy/history';
import { jobCopy } from '../src/copy/job';
import { receiptCopy } from '../src/copy/receipts';
import { runtimeCopy } from '../src/copy/runtime';
import { dashboardCopy } from '../src/copy/workspace';

// #527 O-J3: each retained-snapshot warning names the control that reads its own view again.
it.each([
  ['Dashboard', dashboardCopy.previouslyLoadedJobsMayBeOutdated, dashboardCopy.refreshJobs],
  ['Job', jobCopy.previousJobMetadataMayBeOutdated, jobCopy.refreshJob],
  ['Run', attemptCopy.previousAttemptMetadataMayBeOutdated, attemptCopy.refreshAttempt],
  ['RunHistory', runHistoryCopy.previouslyLoadedAttemptsMayBeOutdated, runHistoryCopy.refreshHistory],
  ['Runtime', runtimeCopy.previouslyReportedRuntimeMayBeOutdated, runtimeCopy.refreshRuntimeReport],
])('the %s stale notice names its real recovery control', (_view, notice, control) => {
  expect(notice).toContain(`Use ${control} to read current details`);
  expect(notice).toMatch(/^Previously (loaded|reported) .+ may be outdated\./);
});

it('keeps the attempt notice clause about independently read evidence panels', () => {
  expect(attemptCopy.previousAttemptMetadataMayBeOutdated).toContain('independent evidence panels retain their own read state');
});

it('has no generic stale notice', () => {
  expect(Object.keys(receiptCopy)).not.toContain('retainedMetadataMayBeOutdated');
  expect(Object.values(receiptCopy)).not.toContain('Previously loaded metadata may be outdated. Refresh to read current details.');
});

it('names Runtime\'s check control distinctly from the session notice\'s Check session', () => {
  expect(runtimeCopy.refreshRuntimeReport).not.toBe('Check session');
});

it('keeps the retained-rows sentence for the Dashboard alert', () => {
  expect(dashboardCopy.previouslyLoadedRowsAreShownBelowTheirStateMayBe).toBe(' Previously loaded rows are shown below; their state may be outdated.');
});
