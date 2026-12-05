import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { cleanup, render, screen, within } from '@testing-library/preact';
import { afterEach, expect, it } from 'vitest';
import type { Run } from '../src/api/generated';
import { decodeContract } from '../src/api/decode';
import { RecordedConfiguration } from '../src/jobs/RecordedConfiguration';

const fixture = (name: string) => readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8');
const run = (name: string) => (decodeContract(fixture(name), { mode: 'producer' }) as { data: Run }).data;
afterEach(cleanup);

it('shows the exact admission record, including harness provenance, as recorded with the attempt', () => {
  const recorded = run('run-configured-agent');
  render(<RecordedConfiguration run={recorded} />);
  const section = within(screen.getByRole('region', { name: 'Recorded configuration' }));
  expect(section.getByText('workflow-reconstruct-agent-acp')).toBeTruthy();
  expect(section.getByText('fixture-agent')).toBeTruthy();
  expect(section.getByText('a'.repeat(64))).toBeTruthy();
  expect(section.getByText('0.30.1')).toBeTruthy();
  expect(section.getByText('Current')).toBeTruthy();
  expect(section.getByText('Reconstruction profile').nextElementSibling?.textContent).toBe('generated-c-make-v1');
  expect(section.getByText(/is not the configuration and does not prove that an agent session ran/)).toBeTruthy();
  expect(section.getByText(/^Source: the configuration the server validated and recorded/)).toBeTruthy();
  expect(section.queryByRole('note')).toBeNull();
});

it('shows a legacy public-settings digest without claiming ACP protocol or SDK provenance', () => {
  const recorded = run('run-configured-legacy');
  render(<RecordedConfiguration run={recorded} />);
  const section = within(screen.getByRole('region', { name: 'Recorded configuration' }));
  expect(section.getByText('legacy-openai-compatible')).toBeTruthy();
  expect(section.getByText('e64b5d550f80dbc059dae755de0c0383f6da7c6b0a45adf516fc32c1e090f7c9')).toBeTruthy();
  expect(section.getByText('Deprecated (retained for compatibility)')).toBeTruthy();
  expect(section.queryByText('0.30.1')).toBeNull();
  expect(section.queryByText(/example.invalid|legacy-key/)).toBeNull();
  expect(section.getByText('Harness protocol version').nextElementSibling?.textContent).toBe('Not recorded');
  expect(section.getByText('Harness SDK version').nextElementSibling?.textContent).toBe('Not recorded');
});

it('shows a missing digest as not recorded without explaining a digest that is absent', () => {
  render(<RecordedConfiguration run={run('run-legacy-without-digest')} />);
  const section = within(screen.getByRole('region', { name: 'Recorded configuration' }));
  expect(section.getByText('Configuration digest (SHA-256)').nextElementSibling?.textContent).toBe('Not recorded');
  expect(section.queryByText(/The digest identifies/)).toBeNull();
  expect(section.queryByText('Not applicable', { selector: 'dd' })?.previousElementSibling?.textContent).toBe('Reconstruction profile');
});

it('explains that a refused attempt with a recorded harness may have been refused for a changed harness configuration', () => {
  const recorded = run('run-configured-agent');
  render(<RecordedConfiguration run={{ ...recorded, state: 'failed', resultRevisionId: null, terminalReason: 'REFUSED' }} />);
  const section = within(screen.getByRole('region', { name: 'Recorded configuration' }));
  expect(section.getByRole('note').textContent).toBe('If the server refused this attempt because its agent harness configuration changed after the attempt '
    + 'was admitted, nothing ran under the changed configuration. Start a new attempt to use the current configuration.');
  expect(section.getByText('fixture-agent')).toBeTruthy();
  cleanup();
  const evidence = run('run-configured-agent');
  render(<RecordedConfiguration run={{ ...evidence, terminalReason: 'REFUSED', harnessCapabilityId: 'evidence-only', configuration: {
    ...evidence.configuration!, optionId: 'workflow-reconstruct-evidence-only', mode: 'evidence-only', contactsAgent: false, harness: null,
  } }} />);
  expect(screen.queryByRole('note')).toBeNull();
});

it('keeps an attempt without a record distinct from one that never contacts an agent', () => {
  const { unmount } = render(<RecordedConfiguration run={run('run-completed-unaccepted')} />);
  expect(screen.getByText(/recorded before admission configuration was retained/)).toBeTruthy();
  unmount();
  const evidence = run('run-configured-agent');
  render(<RecordedConfiguration run={{ ...evidence, harnessCapabilityId: 'evidence-only', configuration: {
    ...evidence.configuration!, optionId: 'workflow-reconstruct-evidence-only', mode: 'evidence-only', contactsAgent: false, harness: null,
  } }} />);
  expect(screen.getByText('No agent harness: this attempt never contacts an agent.')).toBeTruthy();
});

it('labels omitted older-server configuration as not recorded rather than inventing one', () => {
  const older = (decodeContract(fixture('legacy-run-before-configuration'), { mode: 'response' }) as { data: Run }).data;
  expect(older.configuration).toBeUndefined();
  render(<RecordedConfiguration run={older} />);
  expect(screen.getByText('This attempt was recorded before admission configuration was retained. Its harness capability, any recorded '
    + 'launch selection and its limits are shown elsewhere on this page.')).toBeTruthy();
  expect(screen.queryByText(/^Source: the configuration the server validated/)).toBeNull();
  expect(screen.queryByText('No agent harness: this attempt never contacts an agent.')).toBeNull();
});

it('shows older-server configuration without inventing a reconstruction profile or budget', () => {
  const older = run('legacy-run-before-reconstruction');
  render(<RecordedConfiguration run={older} />);
  expect(screen.getByText('fixture-agent')).toBeTruthy();
  expect(screen.queryByText('generated-c-make-v1')).toBeNull();
  expect(screen.queryByText('120000')).toBeNull();
  expect(screen.queryByText(/recorded before admission configuration was retained/)).toBeNull();
});

it('refuses a recorded harness that disagrees with the harness the attempt submitted', () => {
  expect(() => decodeContract(fixture('invalid-run-configuration-harness-mismatch'), { mode: 'producer' })).toThrow();
  expect(() => decodeContract(fixture('invalid-run-configuration-secret-field'), { mode: 'producer' })).toThrow();
});
