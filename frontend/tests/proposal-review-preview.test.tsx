import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { render } from 'preact';
import { screen, within } from '@testing-library/preact';
import { expect, it, vi } from 'vitest';

it('the root-hosted preview entry opens exact snapshots under the configured root', async () => {
  const root = document.createElement('div');
  root.id = 'proposal-review-preview';
  document.body.append(root);
  const fixture: unknown = JSON.parse(readFileSync(resolve(process.cwd(), 'tests/fixtures/proposal-review/valid.json'), 'utf8'));
  vi.stubGlobal('fetch', () => Promise.resolve(new Response(JSON.stringify(fixture))));
  try {
    await import('../src/review/proposalReviewPreview');
    const file = await screen.findByRole('article', { name: 'src/shared.c' });
    for (const side of ['base', 'candidate'] as const) {
      const href = within(file).getByRole('link', { name: `Open exact ${side} snapshot` }).getAttribute('href');
      expect(href).toMatch(/^\/jobs\//);
      expect(href).toContain(`/revision_${side}_001/source-files/${side}_shared_source?`);
    }
  } finally {
    render(null, root);
    root.remove();
  }
});
