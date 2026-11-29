import { recoverySummaryCopy as copy } from '../copy/workspace';
import { message as displayMessage } from '../shared/messages';
import { useEffect, useState } from 'preact/hooks';
import { useFocusedPositionAnchor } from '../shared/focusAnchor';
import { ApiClientError, withApiFailureReference } from '../api/client';
import type { createApiClient } from '../api/client';
import type { Recovery } from '../api/generated';

import { receive } from '../shared/receiptTime';
import type { Received } from '../shared/receiptTime';
import { MetadataReceipt } from '../shared/MetadataReceipt';

type RecoveryClient = ReturnType<typeof createApiClient>;

/** Independent display-only snapshot: one bounded read on entry and each explicit refresh. */
export function RecoverySummary({ client, refresh }: {
  client: RecoveryClient;
  refresh: number;
}) {
  const [state, setState] = useState<{ client: RecoveryClient | null; refresh: number; data: Received<Recovery> | null; error: string; busy: boolean }>({
    client: null, refresh: -1, data: null, error: '', busy: false,
  });
  useEffect(() => {
    const controller = new AbortController();
    setState({ client, refresh, data: null, error: '', busy: false });
    void client.get('recovery', '/recovery', { signal: controller.signal }).then(response => {
      if (!controller.signal.aborted) setState({ client, refresh, data: receive(response.data), error: '', busy: false });
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      const busy = failure instanceof ApiClientError && failure.serverCode === 'RECOVERY_INSPECTION_BUSY';
      setState({ client, refresh, data: null, busy, error: busy ? '' : withApiFailureReference(
        copy.recoveryFilesCouldNotBeInspectedRecoveryStateIsUnknown, failure) });
    });
    return () => { controller.abort(); };
  }, [client, refresh]);
  // Never paint a previous client/refresh snapshot while its effect is being replaced.
  const current = state.client === client && state.refresh === refresh;
  const observation = current ? state.data : null;
  const data = observation?.value;
  const error = current ? state.error : '';
  const busy = current && state.busy;
  const hidden = Boolean(data?.inventoryComplete && data.retainedUploadStages === 0 && data.retainedMetadataFiles === 0);
  // This summary renders above the job list and settles on its own read; the reader's focused row must not move (#527).
  useFocusedPositionAnchor(hidden ? 'hidden' : `${busy}/${error}/${data ? 'data' : 'reading'}`);
  if (data?.inventoryComplete && data.retainedUploadStages === 0 && data.retainedMetadataFiles === 0) return null;
  return <section aria-labelledby="recovery-summary-title" class="notice">
    <h3 id="recovery-summary-title">{busy ? copy.recoveryInspectionPaused : copy.retainedRecoveryFiles}</h3>
    {busy ? <p role="status">{copy.anUploadIsInProgressRefreshJobsAfterUploadsFinish}</p>
      : error ? <p role="status">{error}</p> : !data ? <p role="status">{copy.inspectingRecoveryFiles}</p> : <>
      <MetadataReceipt kind="recovery" receipt={observation?.receipt} />
      <p>{displayMessage(copy.inventory, { qualifier: data.inventoryComplete ? copy.observed : copy.atLeast, stages: data.retainedUploadStages, metadata: data.retainedMetadataFiles, bytes: data.observedBytes })}</p>
      {!data.inventoryComplete && <p>{copy.inspectionIsIncompleteAdditionalFilesOrBytesMayRemain}</p>}
      <p>{copy.preserveTheseFilesUntilRecoveryHasBeenVerifiedCountsAre}</p>
      <p>{copy.refreshJobsToInspectRecoveryFilesAgain}</p>
    </>}
  </section>;
}
