import { commonCopy } from '../copy/common';
import { textMessage } from '../shared/messages';
export type ApiErrorCode = 'invalid_json' | 'response_too_large' | 'invalid_response'
  | 'unsupported_contract' | 'unexpected_response' | 'http_error' | 'network_error'
  | 'timeout' | 'aborted' | 'invalid_request' | 'invalid_headers';

export const startPrerequisiteCodes = [
  'SANDBOX_HELPER_MISSING', 'PROBE_FAILED', 'PROBE_TIMEOUT', 'PREREQUISITES_UNKNOWN', 'SANDBOX_HELPER_UNCHECKED',
  'GHIDRA_MISSING', 'HARNESS_NOT_CONFIGURED', 'HARNESS_UNSUPPORTED', 'HARNESS_CONFIGURATION_INVALID',
  'AGENT_PREFLIGHT_FAILED', 'EXPLORATION_HELPERS_UNQUALIFIED', 'MODULE_COMPILATION_UNQUALIFIED',
  'REPAIR_VALIDATOR_UNQUALIFIED',
] as const;
export type StartPrerequisiteCode = typeof startPrerequisiteCodes[number];

/** Diagnostics contain bounded correlation metadata, never a response body, URL or token. */
export class ApiClientError extends Error {
  readonly code: ApiErrorCode;
  readonly status: number | undefined;
  readonly requestId: string | undefined;
  readonly serverCode: string | undefined;
  readonly startPrerequisite: StartPrerequisiteCode | undefined;

  constructor(code: ApiErrorCode, metadata: {
    status?: number; requestId?: string; serverCode?: string; startPrerequisite?: StartPrerequisiteCode;
  } = {}) {
    super(`Web API request failed (${code}).`);
    this.name = 'ApiClientError';
    this.code = code;
    this.status = metadata.status;
    this.requestId = metadata.requestId;
    this.serverCode = metadata.serverCode;
    this.startPrerequisite = metadata.startPrerequisite;
  }
}

// The server generates lowercase UUID request IDs. Transport-valid opaque IDs are
// deliberately not suitable for display: only this known diagnostic shape may
// cross into user-facing text.
const canonicalRequestId = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function apiFailureReference(error: unknown): string | undefined {
  return error instanceof ApiClientError && error.status !== undefined && error.status >= 400 && error.status <= 599
    && error.requestId && canonicalRequestId.test(error.requestId)
    ? error.requestId : undefined;
}

/** Append only a vetted correlation ID to a fixed, locally authored message. */
export function withApiFailureReference(message: string, error: unknown): string {
  const requestId = apiFailureReference(error);
  return requestId ? textMessage(commonCopy.failureReference, { message, reference: requestId }) : message;
}
