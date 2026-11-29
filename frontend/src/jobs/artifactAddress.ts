import { jobPath } from '../app/paths';

/**
 * Job Artifacts address state (#551, #495): only opaque server identifiers and the server's page cursor are saved,
 * never names, paths, digests or content. `revision` narrows an attempt, so it is valid only together with `run`.
 */
export type JobArtifactAddress = {
  run: string | null; revision: string | null; cursor: string | null; artifact: string | null;
};

export const EMPTY_ARTIFACT_ADDRESS: JobArtifactAddress = { run: null, revision: null, cursor: null, artifact: null };

const ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const KEYS = ['run', 'revision', 'cursor', 'artifact'] as const;
const MAX_SEARCH = 1024;

function invalid(): never { throw new Error('The saved artifact catalog address is invalid.'); }

/** Parse the complete search; unknown, repeated or malformed keys make the whole saved address invalid. */
export function jobArtifactAddress(search: string): JobArtifactAddress {
  if (search.length > MAX_SEARCH) return invalid();
  const params = new URLSearchParams(search), result: Record<string, string | null> = { ...EMPTY_ARTIFACT_ADDRESS };
  const seen = new Set<string>();
  for (const [key, value] of params) {
    if (!(KEYS as readonly string[]).includes(key) || seen.has(key) || !ID.test(value)) return invalid();
    seen.add(key); result[key] = value;
  }
  if (result.revision !== null && result.run === null) return invalid();
  return result as JobArtifactAddress;
}

/** Canonical address in fixed key order, so an unchanged selection always serializes to the same entry. */
export function jobArtifactsPath(basePath: string, jobId: string, address: Partial<JobArtifactAddress> = {}): string {
  const complete = { ...EMPTY_ARTIFACT_ADDRESS, ...address }, params = new URLSearchParams();
  for (const key of KEYS) {
    const value = complete[key];
    if (value !== null) params.set(key, value);
  }
  const search = params.toString() ? `?${params.toString()}` : '';
  jobArtifactAddress(search);
  return `${jobPath(basePath, jobId)}/artifacts${search}`;
}
