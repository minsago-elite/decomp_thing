import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/preact';
import { beforeEach, expect, it, vi } from 'vitest';
import type * as ClientModule from '../src/api/client';
import type { Bootstrap, EntityDetail, FunctionInventory, ModuleDetail, ModuleInventory, RevisionFile } from '../src/api/generated';
import { structureCopy as copy } from '../src/copy/structure';
import { App } from '../src/app/App';
import { createBrowserSession } from '../src/session/session';
import { functionLocation, functionReadRoute, functionSearch, structureReadRoute } from '../src/structure/navigation';
import { structureListPath } from '../src/structure/paths';
import { apiPath } from '../src/app/paths';
import { ApiClientError } from '../src/api/errors';
import { sourceCopy } from '../src/copy/sources';

const transport = vi.hoisted(() => ({ get: vi.fn<(kind: string, path: string, options: { signal: AbortSignal }) => Promise<unknown>>() }));
vi.mock('../src/api/client', async load => ({ ...await load<typeof ClientModule>(), createApiClient: () => transport }));
const fixture = <T,>(name: string) => (JSON.parse(readFileSync(resolve(process.cwd(), `../contracts/web/v1/fixtures/${name}.json`), 'utf8')) as { data: T }).data;
const bootstrap = fixture<Bootstrap>('bootstrap');
const inventory = fixture<FunctionInventory>('function-inventory');
const selected = inventory.binding;
const revision = `/nested/jobs/${selected.jobId}/runs/${selected.runId}/revisions/${selected.revisionId}`;
const api = `/jobs/${selected.jobId}/runs/${selected.runId}/revisions/${selected.revisionId}`;
beforeEach(() => { transport.get.mockReset(); });

async function session() {
  const value = createBrowserSession({
    bootstrap: () => Promise.resolve({ ...bootstrap, basePath: '/nested/', sessionExpiresAt: new Date(Date.now() + 60000).toISOString() }),
    exchange: vi.fn(), logout: () => Promise.resolve(),
  }, '/nested');
  await value.initialize({ kind: 'absent' });
  return value;
}

it('keeps inventory filters, sorting and cursors in the URL and reads one bounded page at a time', async () => {
  const auth = await session();
  const last = { ...inventory, items: inventory.items.slice(0, 2), page: { ...inventory.page, nextCursor: null } };
  transport.get.mockImplementation((_kind, path) => Promise.resolve({ data: path.includes('cursor=') ? last : inventory }));
  history.replaceState(null, '', `${revision}/functions`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const table = await screen.findByRole('table', { name: copy.functionsTitle });
    expect(transport.get).toHaveBeenCalledWith('functionInventory', `${api}/functions?limit=100`, expect.anything());
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(4);
    expect(within(rows[1]!).getByText('0x401000')).toBeTruthy();
    expect(screen.getByText('Showing 1–3 of 5 matching functions (5 recorded).')).toBeTruthy();
    const main = within(table).getByRole('link', { name: 'main' });
    expect(main.getAttribute('href')).toBe(`${revision}/functions/fn_0000000000401000?structureVersion=${inventory.structureVersion}`);
    expect(within(table).getAllByRole('link', { name: 'core' })[0]!.getAttribute('href')).toContain(`${revision}/modules/core?structureVersion=`);
    expect(within(table).getByText(copy.ownership.unowned)).toBeTruthy();
    expect(within(table).getByText(copy.evidence.excluded)).toBeTruthy();
    expect(screen.getByText(copy.assessment.unassessed)).toBeTruthy();

    fireEvent.input(screen.getByRole('searchbox', { name: copy.search }), { target: { value: 'help' } });
    fireEvent.change(screen.getByRole('combobox', { name: copy.evidenceFilter }), { target: { value: 'unresolved' } });
    fireEvent.change(screen.getByRole('combobox', { name: copy.sort }), { target: { value: 'name' } });
    fireEvent.click(screen.getByRole('button', { name: copy.apply }));
    await waitFor(() => expect(location.search).toBe('?sort=name&search=help&evidence=unresolved'));
    await waitFor(() => expect(transport.get).toHaveBeenLastCalledWith('functionInventory',
      `${api}/functions?sort=name&search=help&evidence=unresolved&limit=100`, expect.anything()));
    await waitFor(() => expect(document.activeElement?.textContent).toBe(copy.results));

    fireEvent.click(await screen.findByRole('button', { name: copy.next }));
    await waitFor(() => expect(new URLSearchParams(location.search).get('cursor')).toBe(inventory.page.nextCursor));
    await waitFor(() => expect(transport.get).toHaveBeenLastCalledWith('functionInventory',
      `${api}/functions?sort=name&search=help&evidence=unresolved&cursor=${inventory.page.nextCursor}&limit=100`, expect.anything()));
    await screen.findByText('Showing 4–5 of 5 matching functions (5 recorded).');
    expect(screen.getByRole('button', { name: copy.first })).toHaveProperty('disabled', false);
    expect(screen.getByRole('button', { name: copy.next })).toHaveProperty('disabled', true);
    fireEvent.click(screen.getByRole('button', { name: copy.first }));
    await waitFor(() => expect(location.search).toBe('?sort=name&search=help&evidence=unresolved'));
    await screen.findByText('Showing 1–3 of 5 matching functions (5 recorded).');
  } finally { auth.dispose(); }
});

it('reuses the displayed first page on a repeated filter submission and goes Back to the previous filter', async () => {
  const auth = await session();
  const filtered = { ...inventory, matchedFunctions: 1, items: inventory.items.slice(0, 1), page: { ...inventory.page, nextCursor: null } };
  transport.get.mockImplementation((_kind, path) => Promise.resolve({ data: path.includes('search=main') ? filtered : inventory }));
  history.replaceState(null, '', `${revision}/functions`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const firstField = await screen.findByRole('searchbox');
    fireEvent.input(firstField, { target: { value: 'main' } });
    fireEvent.submit(firstField.closest('form')!);
    await screen.findByText('Showing 1–1 of 1 matching functions (5 recorded).');
    const results = screen.getByRole('heading', { name: copy.results });
    await waitFor(() => expect(document.activeElement).toBe(results));
    const entries = history.length;
    const field = screen.getByRole('searchbox');
    field.focus();
    fireEvent.submit(field.closest('form')!);
    expect(document.activeElement).toBe(results);
    expect(history.length).toBe(entries);
    expect(transport.get).toHaveBeenCalledTimes(2);

    await act(() => { history.back(); });
    await screen.findByText('Showing 1–3 of 5 matching functions (5 recorded).');
    expect(location.search).toBe('');
    expect(screen.getByRole('searchbox')).toHaveProperty('value', '');
    expect(transport.get).toHaveBeenCalledTimes(3);
  } finally { auth.dispose(); }
});

it('recognizes the current filter in a bookmarked URL with explicit defaults', async () => {
  const auth = await session();
  transport.get.mockResolvedValue({ data: inventory });
  history.replaceState(null, '', `${revision}/functions?order=asc&search=main&sort=address`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const field = await screen.findByRole('searchbox');
    const entries = history.length;
    field.focus();
    fireEvent.submit(field.closest('form')!);
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: copy.results }));
    expect(location.search).toBe('?order=asc&search=main&sort=address');
    expect(history.length).toBe(entries);
    expect(transport.get).toHaveBeenCalledTimes(1);
  } finally { auth.dispose(); }
});

it('applies unchanged filters from a continuation by loading the first page', async () => {
  const auth = await session();
  transport.get.mockResolvedValue({ data: inventory });
  history.replaceState(null, '', `${revision}/functions?search=main&cursor=${inventory.page.nextCursor}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const field = await screen.findByRole('searchbox');
    field.focus();
    fireEvent.submit(field.closest('form')!);
    await waitFor(() => expect(location.search).toBe('?search=main'));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('heading', { name: copy.results })));
    expect(transport.get).toHaveBeenCalledTimes(2);
    expect(transport.get).toHaveBeenLastCalledWith('functionInventory', `${api}/functions?search=main&limit=100`, expect.anything());
  } finally { auth.dispose(); }
});

it.each(['wait', 'move'] as const)('respects the reader’s choice to %s during a function filter read', async choice => {
  const auth = await session();
  let finish!: (value: { data: FunctionInventory }) => void;
  const pending = new Promise<{ data: FunctionInventory }>(resolve => { finish = resolve; });
  transport.get.mockResolvedValueOnce({ data: inventory }).mockReturnValueOnce(pending);
  history.replaceState(null, '', `${revision}/functions`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const field = await screen.findByRole('searchbox');
    field.focus();
    fireEvent.input(field, { target: { value: 'main' } });
    fireEvent.submit(field.closest('form')!);
    await screen.findByText(copy.loading);
    const modules = screen.getByRole('link', { name: copy.browseModules });
    if (choice === 'move') modules.focus();
    await act(async () => { finish({ data: inventory }); await pending; });
    const results = await screen.findByRole('heading', { name: copy.results });
    // The results handoff runs in a Preact after-paint effect.
    await new Promise<void>(done => requestAnimationFrame(() => requestAnimationFrame(() => done())));
    await waitFor(() => expect(document.activeElement).toBe(choice === 'move' ? modules : results));
  } finally { auth.dispose(); }
});

it('states unsupported or exceeded models explicitly instead of an empty successful inventory', async () => {
  const auth = await session();
  for (const name of ['function-inventory-unsupported', 'function-inventory-limit-exceeded']) {
    transport.get.mockReset();
    const data = fixture<FunctionInventory>(name);
    transport.get.mockResolvedValue({ data });
    history.replaceState(null, '', `${revision}/functions`);
    const view = render(<App basePath="/nested" session={auth} />);
    try {
      const alert = await screen.findByRole('alert');
      expect(alert.textContent).toContain(copy.states[data.state]);
      expect(alert.textContent).toContain(data.stateReason!);
      expect(screen.queryByRole('table')).toBeNull();
      expect(screen.queryByText(/No recorded function matches/)).toBeNull();
      expect(screen.getByText(copy.assessment['not-recorded'])).toBeTruthy();
    } finally { view.unmount(); }
  }
  auth.dispose();
});

it('restores focus when traversal removes a Structure entity reference', async () => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-function-references');
  const path = `${revision}/functions/${detail.entity!.selector}`;
  history.replaceState(null, '', path + '?structureVersion=' + detail.structureVersion);
  transport.get.mockResolvedValue({ data: detail });
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByRole('link', { name: 'helper' });
    fireEvent.click(screen.getByRole('button', { name: copy.refresh }));
    await waitFor(() => expect(location.search).toBe(''));
    const title = screen.getByRole('heading', { name: copy.entityTitles.function, level: 1 });
    for (const [direction, moveFocus] of [['back', false], ['forward', false], ['back', true]] as const) {
      const reference = await screen.findByRole('link', { name: 'helper' });
      reference.focus();
      let finish: (() => void) | undefined;
      transport.get.mockImplementationOnce(() => new Promise(resolve => { finish = () => resolve({ data: detail }); }));
      await act(() => { history[direction](); });
      await waitFor(() => expect(finish).toBeDefined());
      expect(reference.isConnected).toBe(false);
      const destination = moveFocus ? screen.getByRole('link', { name: copy.returnAttempt }) : title;
      if (moveFocus) destination.focus();
      await act(() => { finish!(); });
      await screen.findByRole('link', { name: 'helper' });
      expect(document.activeElement).toBe(destination);
    }
  } finally { auth.dispose(); }
});

it('shows entity facts with bounded previews, revision-scoped cross links and unrecorded families', async () => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-function-references');
  transport.get.mockResolvedValue({ data: detail });
  history.replaceState(null, '', `${revision}/functions/fn_0000000000401000?structureVersion=${detail.structureVersion}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByRole('heading', { name: 'main', level: 2 });
    expect(transport.get).toHaveBeenCalledWith('entityDetail',
      `${api}/functions/fn_0000000000401000?structureVersion=${detail.structureVersion}`, expect.anything());
    expect(screen.getByText(copy.pinnedNotice)).toBeTruthy();
    const helper = screen.getByRole('link', { name: 'helper' });
    expect(helper.getAttribute('href')).toBe(`${revision}/functions/fn_0000000000401100?structureVersion=${detail.structureVersion}`);
    expect(screen.getAllByText(/no record in this program model/, { selector: 'li' }).map(item => item.textContent?.split(':')[0])).toEqual(['fn_00000000deadbeef', 'global_missing']);
    const pin = `?sourceSha256=${detail.sourceSha256}&metadataVersion=${detail.metadataVersion}`;
    for (const [path, fileId] of [
      ['src/modules/core.c', detail.entity!.sources.implementationFileId],
      ['include/modules/core.h', detail.entity!.sources.interfaceFileId],
      ['include/decomp_types.h', detail.entity!.sources.sharedInterfaceFileId],
    ]) expect(screen.getByRole('link', { name: path! }).getAttribute('href')).toBe(`${revision}/source-files/${fileId}${pin}`);
    expect(screen.getByText(copy.textNotRecorded)).toBeTruthy();
    fireEvent.click(screen.getByText(copy.capabilitiesTitle));
    const families = screen.getByText(copy.capabilitiesTitle).closest('details')!.textContent;
    for (const family of ['type-layouts', 'abi-interfaces', 'cpp-object-model'] as const) {
      expect(families).toContain(`${copy.capabilityNames[family]}: ${copy.capabilityStates['not-recorded']}`);
    }
  } finally { auth.dispose(); }

  const truncated = fixture<EntityDetail>('entity-detail-function');
  transport.get.mockReset(); transport.get.mockResolvedValue({ data: truncated });
  const second = await session();
  history.replaceState(null, '', `${revision}/functions/fn_0000000000401100`);
  const view = render(<App basePath="/nested" session={second} />);
  try {
    await screen.findByText('Preview of the first 2048 of 5000 displayed characters, after redaction. Open the generated source to inspect the complete reconstruction.');
    expect(screen.getAllByRole('link', { name: 'helper' }).map(link => link.getAttribute('href'))).toContain(
      `${revision}/globals/global_0000000000404000?structureVersion=${truncated.structureVersion}`);
  } finally { view.unmount(); second.dispose(); }
});

it.each([0, 1, 20])('discloses a bounded collision subset even when only %i items fit', async shown => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-function');
  const peer = detail.entity!.collisions.items[0]!;
  const items = Array.from({ length: shown }, (_, index) => ({ ...peer, entityId: `collision_${index}` }));
  detail.entity!.collisions = { total: 22, items };
  transport.get.mockResolvedValue({ data: detail });
  history.replaceState(null, '', `${revision}/functions/${detail.entity!.selector}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const heading = await screen.findByRole('heading', { name: copy.collisionsTitle, level: 3 });
    const collisions = within(heading.closest('section')!);
    expect(collisions.getByText(`Showing ${shown} of 22.`)).toBeTruthy();
    expect(collisions.queryAllByRole('listitem')).toHaveLength(shown);
    expect(collisions.queryByText(copy.noCollisions)).toBeNull();
    for (const link of collisions.queryAllByRole('link')) {
      expect(link.getAttribute('href')).toContain(`?structureVersion=${detail.structureVersion}`);
    }
  } finally { auth.dispose(); }
});

it.each([0, 1])('does not report omissions for a complete collision list of %i items', async total => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-function');
  detail.entity!.collisions = { total, items: detail.entity!.collisions.items.slice(0, total) };
  transport.get.mockResolvedValue({ data: detail });
  history.replaceState(null, '', `${revision}/functions/${detail.entity!.selector}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const heading = await screen.findByRole('heading', { name: copy.collisionsTitle, level: 3 });
    const collisions = within(heading.closest('section')!);
    expect(collisions.queryByText(/^Showing/)).toBeNull();
    expect(collisions.queryAllByRole('listitem')).toHaveLength(total);
    expect(collisions.queryByText(copy.noCollisions) !== null).toBe(total === 0);
  } finally { auth.dispose(); }
});

it('refuses a response from a different structure version than the pinned link', async () => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-global');
  transport.get.mockResolvedValue({ data: detail });
  history.replaceState(null, '', `${revision}/globals/global_0000000000404000?structureVersion=${'8'.repeat(64)}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(copy.expired);
    expect(screen.queryByRole('heading', { name: 'helper', level: 2 })).toBeNull();
    // The inventory link survives the failed pinned read, and refresh reads the current, unpinned records.
    expect(screen.getByRole('link', { name: copy.returnFunctions }).getAttribute('href')).toBe(`${revision}/functions`);
    fireEvent.click(screen.getByRole('button', { name: copy.refresh }));
    await screen.findByRole('heading', { name: 'helper', level: 2 });
    expect(location.search).toBe('');
    expect(transport.get).toHaveBeenLastCalledWith('entityDetail', `${api}/globals/global_0000000000404000`, expect.anything());
  } finally { auth.dispose(); }
});

it('keeps module recovery navigation and refreshes a changed pinned module to current records', async () => {
  const auth = await session();
  const detail = fixture<ModuleDetail>('module-detail');
  transport.get.mockImplementation((_kind, path) => path.includes('structureVersion=')
    ? Promise.reject(new ApiClientError('http_error', { status: 409, serverCode: 'STRUCTURE_CHANGED' })) : Promise.resolve({ data: detail }));
  history.replaceState(null, '', `${revision}/modules/extra?structureVersion=${'8'.repeat(64)}&kind=globals`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain(copy.expired);
    expect(screen.getByRole('link', { name: copy.returnModules }).getAttribute('href')).toBe(`${revision}/modules`);
    fireEvent.click(screen.getByRole('button', { name: copy.refresh }));
    await screen.findByRole('table', { name: copy.ownedKinds.globals });
    expect(location.search).toBe('?kind=globals');
  } finally { auth.dispose(); }
});

it('shows module ownership, progress, source links and owned entities without reading source bodies', async () => {
  const auth = await session();
  const detail = fixture<ModuleDetail>('module-detail');
  transport.get.mockResolvedValue({ data: detail });
  history.replaceState(null, '', `${revision}/modules/extra`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const table = await screen.findByRole('table', { name: copy.ownedKinds.functions });
    expect(transport.get).toHaveBeenCalledWith('moduleDetail', `${api}/modules/extra?kind=functions&limit=50`, expect.anything());
    expect(within(table).getByText(copy.unrecordedEntity)).toBeTruthy();
    expect(within(table).getByText(copy.ownership.ambiguous)).toBeTruthy();
    expect(screen.getByText(copy.declarations.unaccepted)).toBeTruthy();
    const pin = `?sourceSha256=${detail.sourceSha256}&metadataVersion=${detail.metadataVersion}`;
    expect(screen.getByRole('link', { name: 'src/modules/extra.c' }).getAttribute('href')).toBe(`${revision}/source-files/${detail.module!.implementationFileId}${pin}`);
    expect(screen.getByRole('link', { name: 'include/modules/extra.h' }).getAttribute('href')).toBe(`${revision}/source-files/${detail.module!.interfaceFileId}${pin}`);
    expect(screen.getByRole('link', { name: copy.showInInventory }).getAttribute('href')).toBe(`${revision}/functions?module=extra`);
    expect(screen.getByRole('link', { name: copy.ownedKinds.globals }).getAttribute('href')).toBe(`${revision}/modules/extra?kind=globals`);
    expect(transport.get).toHaveBeenCalledOnce();
  } finally { auth.dispose(); }
});

it('refuses a newer manifest generation after following an entity generated-source link', async () => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-function-references');
  const source = fixture<RevisionFile>('revision-file-root');
  const fileId = detail.entity!.sources.implementationFileId!;
  const newer = { ...source, binding: selected, sourceSha256: detail.sourceSha256, metadataVersion: '9'.repeat(64),
    item: { ...source.item, fileId } };
  transport.get.mockImplementation(kind => Promise.resolve({ data: kind === 'entityDetail' ? detail : newer }));
  history.replaceState(null, '', `${revision}/functions/fn_0000000000401000`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const link = await screen.findByRole('link', { name: 'src/modules/core.c' });
    fireEvent.click(link);
    await waitFor(() => expect(location.pathname).toBe(`${revision}/source-files/${fileId}`));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(sourceCopy.expired);
    expect(location.search).toBe(`?sourceSha256=${detail.sourceSha256}&metadataVersion=${detail.metadataVersion}`);
    expect(transport.get.mock.calls.some(([kind]) => kind === 'revisionFile')).toBe(true);
    expect(transport.get.mock.calls.every(([kind]) => ['entityDetail', 'revisionFile'].includes(kind))).toBe(true);
  } finally { auth.dispose(); }
});

it('summarizes recorded totals and diagnostics in the module inventory', async () => {
  const auth = await session();
  const modules = fixture<ModuleInventory>('module-inventory');
  transport.get.mockResolvedValue({ data: modules });
  history.replaceState(null, '', `${revision}/modules`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const summary = await screen.findByRole('table', { name: copy.summaryTitle });
    expect(within(summary).getByRole('rowheader', { name: copy.summaryKinds.functions })).toBeTruthy();
    expect(screen.getByText(copy.unresolvedCalls).nextElementSibling?.textContent).toBe('1');
    const list = screen.getByRole('table', { name: copy.modulesTitle });
    expect(within(list).getByRole('link', { name: 'core' }).getAttribute('href')).toBe(`${revision}/modules/core?structureVersion=${modules.structureVersion}`);
    expect(screen.getByText('Showing 1–2 of 2 modules.')).toBeTruthy();
  } finally { auth.dispose(); }
});

it('rejects foreign bindings and invalid structure URLs before rendering facts', async () => {
  const auth = await session();
  transport.get.mockResolvedValue({ data: { ...inventory, binding: { ...selected, revisionId: 'foreign' } } });
  history.replaceState(null, '', `${revision}/functions`);
  const view = render(<App basePath="/nested" session={auth} />);
  try {
    expect((await screen.findByRole('alert')).textContent).toContain(copy.unavailable);
    expect(screen.queryByRole('table')).toBeNull();
  } finally { view.unmount(); }
  transport.get.mockReset();
  for (const search of ['?sort=size', '?unknown=1', '?cursor=bad', '?status=verified']) {
    history.replaceState(null, '', `${revision}/functions${search}`);
    const invalid = render(<App basePath="/nested" session={auth} />);
    try { expect((await screen.findByRole('alert')).textContent).toBe(copy.invalid); } finally { invalid.unmount(); }
  }
  expect(transport.get).not.toHaveBeenCalled();
  auth.dispose();
});

it('keeps the longest accepted Unicode search valid after URL serialization', () => {
  for (const text of ['名'.repeat(256), '😀'.repeat(128)]) {
    const query = { ...functionLocation(''), search: text, module: 'm'.repeat(128), cursor: `${'5'.repeat(64)}_9999999_${'a'.repeat(32)}` };
    const search = functionSearch(query);
    expect(search.length).toBeGreaterThan(text.startsWith('名') ? 2048 : 1536);
    expect(functionLocation(search)).toEqual(query);
    expect(structureListPath('/nested', selected, 'functions', search)).toBe(`${revision}/functions${search}`);
    expect(() => apiPath('/nested', functionReadRoute(selected, query))).not.toThrow();
  }
});

it('refreshes a module detail from its first owned page after its cursor becomes invalid', async () => {
  const auth = await session();
  const detail = fixture<ModuleDetail>('module-detail');
  const cursor = `${'5'.repeat(64)}_50_${'a'.repeat(32)}`;
  transport.get.mockImplementation((_kind, path) => path.includes('cursor=')
    ? Promise.reject(new ApiClientError('http_error', { status: 400, serverCode: 'INVALID_CURSOR' })) : Promise.resolve({ data: detail }));
  history.replaceState(null, '', `${revision}/modules/extra?kind=functions&cursor=${cursor}`);
  try {
    render(<App basePath="/nested" session={auth} />);
    expect((await screen.findByRole('alert')).textContent).toContain(copy.expired);
    fireEvent.click(screen.getByRole('button', { name: copy.refresh }));
    await screen.findByRole('table', { name: copy.ownedKinds.functions });
    expect(location.search).toBe('?kind=functions');
    expect(transport.get).toHaveBeenLastCalledWith('moduleDetail', `${api}/modules/extra?kind=functions&limit=50`, expect.anything());
  } finally { auth.dispose(); }
});

it('round-trips inventory selections and builds exact bounded API routes', () => {
  const query = functionLocation('?sort=id&order=desc&search=0x40&status=partial&ownership=ambiguous&module=core');
  expect(functionSearch(query)).toBe('?sort=id&order=desc&search=0x40&status=partial&ownership=ambiguous&module=core');
  expect(functionReadRoute(selected, query)).toBe(`${api}/functions?sort=id&order=desc&search=0x40&status=partial&ownership=ambiguous&module=core&limit=100`);
  expect(functionSearch(functionLocation(''))).toBe('');
  expect(structureReadRoute(selected, 'modules', 'core', { kind: 'types', limit: 50, version: '5'.repeat(64) }))
    .toBe(`${api}/modules/core?kind=types&limit=50&structureVersion=${'5'.repeat(64)}`);
  for (const search of ['?module=../x', '?search=', '?sort=name&sort=id', `?search=${'x'.repeat(257)}`]) {
    expect(() => functionLocation(search)).toThrow();
  }
  expect(() => structureReadRoute(selected, 'functions', '../x')).toThrow();
});


it('uses identical count units for non-BMP structure preview text and its advertised total', async () => {
  const auth = await session();
  const detail = fixture<EntityDetail>('entity-detail-function');
  const value = detail.entity!.texts.find(text => text.field === 'decompiledC')!;
  const text = '🧪'.repeat(1023) + 'x';
  value.preview = { text, characters: '5000', truncated: true };
  transport.get.mockResolvedValue({ data: detail });
  history.replaceState(null, '', `${revision}/functions/fn_0000000000401100`);
  try {
    render(<App basePath="/nested" session={auth} />);
    const expected = copy.textTruncated.replace('{shown}', String(text.length)).replace('{total}', '5000');
    await screen.findByText(expected);
  } finally { auth.dispose(); }
});

it('restores the function filters, sort and page cursor through Back, Forward and reload with the form in step', async () => {
  const auth = await session();
  const filtered = { ...inventory, matchedFunctions: 5 };
  const last = { ...inventory, items: inventory.items.slice(0, 2), page: { ...inventory.page, nextCursor: null } };
  transport.get.mockImplementation((_kind, path) => Promise.resolve({ data: path.includes('cursor=') ? last : path.includes('search=help') ? filtered : inventory }));
  history.replaceState(null, '', `${revision}/functions`);
  const filters = '?sort=name&search=help&evidence=unresolved';
  const traverse = async (direction: 'back' | 'forward', search: string) => {
    await act(() => { if (direction === 'back') history.back(); else history.forward(); });
    await waitFor(() => expect(location.search).toBe(search));
  };
  const form = () => ({ search: screen.getByRole<HTMLInputElement>('searchbox', { name: copy.search }).value,
    evidence: screen.getByRole<HTMLSelectElement>('combobox', { name: copy.evidenceFilter }).value,
    sort: screen.getByRole<HTMLSelectElement>('combobox', { name: copy.sort }).value });
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 1–3 of 5 matching functions (5 recorded).');
    const initial = form();
    fireEvent.input(screen.getByRole('searchbox', { name: copy.search }), { target: { value: 'help' } });
    fireEvent.change(screen.getByRole('combobox', { name: copy.evidenceFilter }), { target: { value: 'unresolved' } });
    fireEvent.change(screen.getByRole('combobox', { name: copy.sort }), { target: { value: 'name' } });
    fireEvent.click(screen.getByRole('button', { name: copy.apply }));
    await waitFor(() => expect(location.search).toBe(filters));
    fireEvent.click(await screen.findByRole('button', { name: copy.next }));
    const paged = `${filters}&cursor=${inventory.page.nextCursor}`;
    await waitFor(() => expect(location.search).toBe(paged));
    await screen.findByText('Showing 4–5 of 5 matching functions (5 recorded).');

    screen.getByRole('button', { name: copy.first }).focus();
    await traverse('back', filters);
    await screen.findByText('Showing 1–3 of 5 matching functions (5 recorded).');
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: copy.results }));
    expect(form()).toEqual({ search: 'help', evidence: 'unresolved', sort: 'name' });
    await traverse('back', '');
    await waitFor(() => expect(form()).toEqual(initial));
    await traverse('forward', filters);
    await waitFor(() => expect(form()).toEqual({ search: 'help', evidence: 'unresolved', sort: 'name' }));
    screen.getByRole('button', { name: copy.next }).focus();
    await traverse('forward', paged);
    await screen.findByText('Showing 4–5 of 5 matching functions (5 recorded).');
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: copy.results }));
    view.unmount(); transport.get.mockClear();
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 4–5 of 5 matching functions (5 recorded).');
    expect(form()).toEqual({ search: 'help', evidence: 'unresolved', sort: 'name' });
    expect(transport.get).toHaveBeenCalledWith('functionInventory',
      `${api}/functions?sort=name&search=help&evidence=unresolved&cursor=${inventory.page.nextCursor}&limit=100`, expect.anything());
  } finally { auth.dispose(); }
}, 15000);

it('reveals a surviving Structure heading on Back between function filters', async () => {
  const auth = await session();
  transport.get.mockResolvedValue({ data: inventory });
  history.replaceState(null, '', revision + '/functions');
  history.pushState(null, '', revision + '/functions?search=help');
  try {
    render(<App basePath="/nested" session={auth} />);
    await screen.findByText('Showing 1–3 of 5 matching functions (5 recorded).');
    const heading = screen.getByRole('heading', { level: 1 });
    heading.focus();
    let top = -400;
    vi.spyOn(heading, 'getBoundingClientRect').mockImplementation(() => new DOMRect(0, top, 200, 40));
    const reveal = vi.fn(() => { top = 20; });
    Object.defineProperty(heading, 'scrollIntoView', { configurable: true, value: reveal });
    await act(() => { history.back(); });
    await waitFor(() => expect(location.search).toBe(''));
    await waitFor(() => expect(reveal).toHaveBeenCalledWith({ block: 'nearest' }));
    expect(document.activeElement).toBe(heading);
    expect(heading.getBoundingClientRect().top).toBe(20);
  } finally { auth.dispose(); }
}, 15000);

it('restores the module detail owned-kind selection through Back, Forward and reload', async () => {
  const auth = await session();
  const detail = fixture<ModuleDetail>('module-detail');
  transport.get.mockImplementation((_kind, path) => {
    const kind = new URL(path, 'https://structure.invalid').searchParams.get('kind') ?? 'functions';
    return Promise.resolve({ data: { ...detail, owned: { ...detail.owned, kind } } });
  });
  const module = `${revision}/modules/extra`;
  history.replaceState(null, '', module);
  const shown = (kind: 'functions' | 'globals') => screen.findByRole('table', { name: copy.ownedKinds[kind] });
  const traverse = async (direction: 'back' | 'forward', search: string) => {
    await act(() => { if (direction === 'back') history.back(); else history.forward(); });
    await waitFor(() => expect(location.search).toBe(search));
  };
  try {
    const view = render(<App basePath="/nested" session={auth} />);
    await shown('functions');
    fireEvent.click(screen.getByRole('link', { name: copy.ownedKinds.globals }));
    await waitFor(() => expect(location.search).toBe('?kind=globals'));
    await shown('globals');
    expect(screen.getByRole('link', { name: copy.ownedKinds.globals }).getAttribute('aria-current')).toBe('page');
    await traverse('back', ''); await shown('functions');
    await traverse('forward', '?kind=globals'); await shown('globals');
    view.unmount(); transport.get.mockClear();
    render(<App basePath="/nested" session={auth} />);
    await shown('globals');
    expect(transport.get.mock.calls.every(([, path]) => path.includes('kind=globals'))).toBe(true);
  } finally { auth.dispose(); }
}, 15000);

it.each(['modules', 'modules/extra'])('hands pagination focus to restored %s results and respects a move during Forward', async path => {
  const auth = await session();
  const owned = path === 'modules/extra';
  const module = fixture<ModuleDetail>('module-detail'), modules = fixture<ModuleInventory>('module-inventory');
  const cursor = inventory.page.nextCursor!;
  if (owned) module.owned!.page.nextCursor = cursor;
  else modules.page.nextCursor = cursor;
  const first = owned ? module : modules;
  const last = owned ? { ...module, owned: { ...module.owned!, page: { ...module.owned!.page, nextCursor: null } } }
    : { ...modules, page: { ...modules.page, nextCursor: null } };
  transport.get.mockImplementation((_kind, route) => Promise.resolve({ data: route.includes('cursor=') ? last : first }));
  history.replaceState(null, '', revision + '/' + path);
  try {
    render(<App basePath="/nested" session={auth} />);
    fireEvent.click(await screen.findByRole('button', { name: copy.next }));
    const start = await screen.findByRole('button', { name: copy.first });
    await waitFor(() => expect(start).toHaveProperty('disabled', false));
    start.focus();
    await act(() => { history.back(); });
    const title = owned ? copy.ownedTitle : copy.moduleResults;
    await waitFor(() => {
      expect(location.search).toBe('');
      expect(document.activeElement).toBe(screen.getByRole('heading', { name: title }));
    });

    let finish: (() => void) | undefined;
    transport.get.mockImplementation(() => new Promise(resolve => { finish = () => resolve({ data: last }); }));
    screen.getByRole('button', { name: copy.next }).focus();
    await act(() => { history.forward(); });
    await waitFor(() => expect(finish).toBeDefined());
    const link = screen.getByRole('link', { name: copy.returnAttempt });
    link.focus();
    await act(() => { finish!(); });
    await screen.findByRole('heading', { name: title });
    expect(document.activeElement).toBe(link);
  } finally { auth.dispose(); }
});

it.each(['functions', 'modules', 'modules/extra'])('restores focus from a removed %s link after a held Back read', async path => {
  const auth = await session();
  const owned = path === 'modules/extra';
  const data = owned ? fixture<ModuleDetail>('module-detail') : path === 'modules' ? fixture<ModuleInventory>('module-inventory') : inventory;
  const title = owned ? copy.ownedTitle : path === 'modules' ? copy.moduleResults : copy.results;
  history.replaceState(null, '', revision + '/' + path);
  history.pushState(null, '', revision + '/' + path + (owned ? '?kind=functions' : '?cursor=' + inventory.page.nextCursor!));
  transport.get.mockResolvedValue({ data });
  try {
    render(<App basePath="/nested" session={auth} />);
    const tableName = owned ? copy.ownedKinds.functions : path === 'modules' ? copy.modulesTitle : copy.functionsTitle;
    const resultLink = () => owned ? screen.getByRole('link', { name: copy.ownedKinds.globals })
      : within(screen.getByRole('table', { name: tableName })).getAllByRole('link')[0]!;
    await screen.findByRole('table', { name: tableName });
    const link = resultLink();
    link.focus();
    let finish: (() => void) | undefined;
    transport.get.mockImplementation(() => new Promise(resolve => { finish = () => resolve({ data }); }));
    await act(() => { history.back(); });
    await waitFor(() => expect(finish).toBeDefined());
    expect(link.isConnected).toBe(false);
    await act(() => { finish!(); });
    const restored = await screen.findByRole('heading', { name: title });
    await waitFor(() => expect(document.activeElement).toBe(restored));
    resultLink().focus();
    finish = undefined;
    await act(() => { history.forward(); });
    await waitFor(() => expect(finish).toBeDefined());
    const elsewhere = screen.getByRole('link', { name: copy.returnAttempt });
    elsewhere.focus();
    await act(() => { finish!(); });
    await screen.findByRole('table', { name: tableName });
    expect(document.activeElement).toBe(elsewhere);
  } finally { auth.dispose(); }
});
