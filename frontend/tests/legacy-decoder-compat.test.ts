import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * v1 compatibility (#513): a reader built from the base branch must still accept every page the
 * server can now send. This materializes that base decoder from Git, unchanged, and runs it in
 * response mode, the mode the client applies to polled pages and streamed events.
 */
const repository = resolve(process.cwd(), '..');
const baseRef = process.env.DECOMP_LEGACY_DECODER_REF ?? 'refs/remotes/origin/master';
const git = (...args: string[]) => execFileSync('git', args, { cwd: repository, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

type LegacyDecoder = { decodeContract(text: string, options?: { mode?: 'producer' | 'response' }): { kind: string; data?: unknown } };
async function legacyDecoder(): Promise<LegacyDecoder> {
  const commit = git('rev-parse', '--verify', `${baseRef}^{commit}`).trim();
  // Inside the frontend root (ignored scratch) so the test runner can transform the TypeScript.
  const target = resolve(process.cwd(), 'build', 'legacy-decoder', commit);
  if (!existsSync(resolve(target, 'complete'))) {
    // The decoder's own imports reach other source modules; take the base source tree unchanged.
    const files = git('ls-tree', '-r', '--name-only', commit, 'frontend/src').split('\n').filter(path => /\.(ts|tsx|json)$/.test(path));
    for (const path of files) {
      const destination = resolve(target, path);
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, git('show', `${commit}:${path}`));
    }
    writeFileSync(resolve(target, 'complete'), commit);
  }
  return await import(/* @vite-ignore */ `../build/legacy-decoder/${commit}/frontend/src/api/decode.ts`) as LegacyDecoder;
}

const wire = (name: string) => readFileSync(resolve(repository, 'contracts/web/v1/fixtures', name), 'utf8');

describe(`base decoder ${baseRef} reads the correlation pages this server sends`, () => {
  it.each([
    'events-observation-revision-unverified.json',
    'events-observation-correlated-poll.json',
    'events-observation-session-conflict.json',
    'events-observation-session-mismatch.json',
    'events-observation-revision-mismatch.json',
    'events-observation-validation-status.json',
  ])('accepts %s as a polled page and as streamed events', async name => {
    const decoder = await legacyDecoder();
    const text = wire(name);
    expect(decoder.decodeContract(text, { mode: 'response' }).kind).toBe('events');
    for (const item of (JSON.parse(text) as { data: { items: unknown[] } }).data.items) {
      expect(decoder.decodeContract(JSON.stringify(item), { mode: 'response' }).kind).toBe('event');
    }
  });
});
