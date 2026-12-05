import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * v1 compatibility (#513): a reader built before task, session and revision correlation must still
 * accept every page the server can now send. This materializes that reader's decoder from Git,
 * unchanged, and runs it in response mode, the mode the client applies to polled pages and
 * streamed events.
 *
 * The base is pinned to the last master commit before #513, so the test keeps exercising a legacy
 * reader after this change merges. CI fetches that exact commit and always runs the test; a local
 * checkout without it skips with the fetch command in the test name.
 */
const PRE_CORRELATION_BASE = 'e413f8b29ce896b5bae8a01b68ce31fc8c57213d';
const repository = resolve(process.cwd(), '..');
const baseRef = process.env.DECOMP_LEGACY_DECODER_REF ?? PRE_CORRELATION_BASE;
const git = (...args: string[]) => execFileSync('git', args, { cwd: repository, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

function resolveBase(): string | null {
  try {
    return git('rev-parse', '--verify', '--quiet', `${baseRef}^{commit}`).trim();
  } catch {
    return null;
  }
}
const commit = resolveBase();
const inCi = process.env.CI === 'true';

type LegacyDecoder = { decodeContract(text: string, options?: { mode?: 'producer' | 'response' }): { kind: string; data?: unknown } };
async function legacyDecoder(base: string): Promise<LegacyDecoder> {
  // Inside the frontend root (ignored scratch) so the test runner can transform the TypeScript.
  const target = resolve(process.cwd(), 'build', 'legacy-decoder', base);
  if (!existsSync(resolve(target, 'complete'))) {
    // The decoder's own imports reach other source modules; take the base source tree unchanged.
    const files = git('ls-tree', '-r', '--name-only', base, 'frontend/src').split('\n').filter(path => /\.(ts|tsx|json)$/.test(path));
    expect(files, `no frontend sources at ${base}`).toContain('frontend/src/api/decode.ts');
    for (const path of files) {
      const destination = resolve(target, path);
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, git('show', `${base}:${path}`));
    }
    expect(existsSync(resolve(target, 'frontend/src/api/decode.ts'))).toBe(true);
    writeFileSync(resolve(target, 'complete'), base);
  }
  return await import(/* @vite-ignore */ `../build/legacy-decoder/${base}/frontend/src/api/decode.ts`) as LegacyDecoder;
}

const wire = (name: string) => readFileSync(resolve(repository, 'contracts/web/v1/fixtures', name), 'utf8');
const pages = [
  'events-observation-revision-unverified.json',
  'events-observation-correlated-poll.json',
  'events-observation-session-conflict.json',
  'events-observation-session-mismatch.json',
  'events-observation-revision-mismatch.json',
  'events-observation-validation-status.json',
];

if (commit === null && !inCi) {
  describe.skip(`base decoder ${baseRef} is not in this checkout; run: git fetch --depth=1 origin ${baseRef}`, () => {
    it.each(pages)('accepts %s', () => undefined);
  });
} else {
  describe(`base decoder ${baseRef} reads the correlation pages this server sends`, () => {
    it('has the pinned base available (always required in CI)', () => {
      expect(commit, `fetch ${baseRef} before running this test`).not.toBeNull();
    });

    it.each(pages)('accepts %s as a polled page and as streamed events', async name => {
      const decoder = await legacyDecoder(commit!);
      const text = wire(name);
      expect(decoder.decodeContract(text, { mode: 'response' }).kind).toBe('events');
      for (const item of (JSON.parse(text) as { data: { items: unknown[] } }).data.items) {
        expect(decoder.decodeContract(JSON.stringify(item), { mode: 'response' }).kind).toBe('event');
      }
    });
  });
}
