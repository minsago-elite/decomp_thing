import type { Run } from '../api/generated';
import { acceptanceOutcomeCopy, attemptOutcomeCopy } from '../copy/attemptOutcome';
import { message } from '../shared/messages';

/** An attempt's own recorded acceptance as readable copy; the recorded protocol value stays visible as code. */
export function RecordedAcceptance({ acceptance }: { acceptance: Run['acceptance'] }) {
  return <>{message(attemptOutcomeCopy.acceptanceValue, { label: acceptanceOutcomeCopy[acceptance], code: <code>{acceptance}</code> })}</>;
}
