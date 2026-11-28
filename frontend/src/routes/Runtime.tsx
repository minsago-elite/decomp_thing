import { runtimeCopy as copy } from '../copy/runtime';
import { message as displayMessage } from '../shared/messages';
import { formatExactBytes } from '../copy/format';
import { commonCopy } from '../copy/common';
import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import type { BrowserSession } from '../session/session';
import { SchedulerSummary } from '../jobs/SchedulerSummary';
import { ProgressRetentionSummary } from '../jobs/ProgressRetentionSummary';
import { MetadataReceipt, StaleMetadataNotice } from '../shared/MetadataReceipt';
import { useFocusedPositionAnchor } from '../shared/focusAnchor';
import { restoreSettledFocus, useDepartingFocus } from '../shared/departingFocus';
import { StorageSummary } from '../jobs/StorageSummary';
import type { BuildIdentity } from '../app/buildIdentity';
import { SupportExport } from '../jobs/SupportExport';
import { usePrivateTransport } from '../session/PrivateTransport';

export default function Runtime({ identity, session = null, basePath = '/' }: { identity: BuildIdentity; session?: BrowserSession | null; basePath?: string }) {
  const { client } = usePrivateTransport(basePath);
  const [state, setState] = useState(() => session?.snapshot());
  const route = useRef<HTMLElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const departingFocus = useDepartingFocus(route);
  // A check disables its control, so Chrome drops focus to the document; it returns once the check settles (#527).
  const settledFrom = useRef<Element | null>(null);
  useLayoutEffect(() => {
    setState(session?.snapshot());
    return session?.subscribe(next => {
      // Only Runtime's own controls are restored; header or notice focus elsewhere belongs to those components.
      const from = departingFocus();
      settledFrom.current = from && route.current?.contains(from) ? from : null;
      setState(next);
    });
  }, [session, departingFocus]);
  useLayoutEffect(() => {
    const from = settledFrom.current; settledFrom.current = null;
    restoreSettledFocus(from, title.current);
  });
  // The stale notice and check control inserted above the reader's focus must not move it (#527).
  useFocusedPositionAnchor(`${state?.status}/${state?.status === 'unavailable' ? state.reason : ''}`);
  // Session invalidation (including unknown-instance refreshes) discards instance-bound storage results.
  const [storageEpoch, setStorageEpoch] = useState(0);
  const observedSession = useRef(session);
  useLayoutEffect(() => {
    if (observedSession.current !== session) {
      observedSession.current = session;
      setStorageEpoch(epoch => epoch + 1);
    }
    return session?.onInvalidated(() => { setStorageEpoch(epoch => epoch + 1); });
  }, [session]);
  const snapshot = state && 'runtime' in state ? state.runtime ?? null : null;
  const runtimeReceipt = state && 'runtimeReceipt' in state ? state.runtimeReceipt : undefined;
  return (
    <section aria-labelledby="runtime-title" ref={route}>
      <p class="eyebrow">{copy.application}</p>
      <h1 id="runtime-title" ref={title} tabIndex={-1}>{copy.runtimeStatus}</h1>
      <section class="build-identity" aria-labelledby="build-identity-title">
        <h2 id="build-identity-title">{copy.pageBuildIdentity}</h2>
        <p>{copy.theseValuesIdentifyTheApplicationThatServedThisPage}</p>
        <dl>
          <dt>{copy.applicationVersion}</dt>
          <dd>{identity.applicationVersion ?? copy.unavailable}</dd>
          <dt>{copy.uiBuild}</dt>
          <dd>{identity.uiBuildId ? <code>{identity.uiBuildId}</code> : copy.unavailable}</dd>
        </dl>
      </section>
      {snapshot ? <section aria-labelledby="server-runtime-title">
        <h2 id="server-runtime-title">{copy.connectedServer}</h2>
        <MetadataReceipt kind="runtime" receipt={runtimeReceipt} />
        <p>{copy.reportedWhenTheLocalSessionWasCheckedOpeningThisView}</p>
        {session && (state?.status === 'authenticated' || state?.status === 'checking'
          || state?.status === 'unavailable' && state.reason === 'connection') &&
          <button type="button" disabled={state.status === 'checking'} onClick={() => { void session.refresh(); }}>
            {state.status === 'checking' ? copy.refreshingRuntimeReport : copy.refreshRuntimeReport}
          </button>}
        {state?.status === 'unavailable' && state.reason === 'connection' && <StaleMetadataNotice kind="runtime" message={copy.previouslyReportedRuntimeMayBeOutdated} />}
        {snapshot.uiBuildId !== identity.uiBuildId && <p role="status" class="notice">{copy.theServerReportsADifferentUIBuildReloadTheApplication}</p>}
        <dl>
          <dt>{copy.readiness}</dt><dd>{snapshot.readiness}</dd>
          <dt>{copy.serverBuild}</dt><dd><code>{snapshot.applicationBuildId}</code></dd>
          <dt>{copy.serverInstance}</dt><dd>{snapshot.serverInstanceId ? <code>{snapshot.serverInstanceId}</code> : copy.notReported}</dd>
          <dt>{copy.java}</dt><dd>{snapshot.runtime.javaVersion}</dd>
          <dt>{copy.platform}</dt><dd>{snapshot.runtime.osName} / {snapshot.runtime.architecture}</dd>
          <dt>{copy.git}</dt><dd>{snapshot.runtime.gitVersion ?? copy.notReported}</dd>
          <dt>{copy.maximumUpload}</dt><dd>{snapshot.limits.maxUploadBytes === '0' ? copy.uploadsUnavailable : formatExactBytes(snapshot.limits.maxUploadBytes)}</dd>
        </dl>
        <SchedulerSummary scheduler={snapshot.runtime.scheduler} />
        <ProgressRetentionSummary retention={snapshot.runtime.progressRetention} />
        <StorageSummary basePath={basePath} invalidationVersion={storageEpoch} />
        <h3>{copy.workflowCapabilities}</h3>
        {snapshot.capabilities.length === 0 ? <p>{copy.noCapabilitiesReported}</p> : <ul>
          {snapshot.capabilities.map(capability => <li key={capability.id}>
            {displayMessage(commonCopy.labeledValue, { label: <strong>{capability.id}</strong>, value: capability.state })}
            {capability.message && <p>{capability.message}</p>}
            {capability.reasonCode && <p>{displayMessage(copy.reason, { reason: <code>{capability.reasonCode}</code> })}</p>}
          </li>)}
        </ul>}
        <SupportExport key={state?.status === 'authenticated' ? state.generation : 'disconnected'} client={client} />
      </section> : <section class="notice" aria-labelledby="runtime-availability-title">
        <h2 id="runtime-availability-title">{copy.runtimeInformationIsNotConnected}</h2>
        <p>{copy.connectALocalSessionToSeeReportedToolAvailabilityAnd}</p>
      </section>}
    </section>
  );
}
