import { expect, it } from 'vitest';
import { artifactRouteSearch } from '../src/jobs/ArtifactCatalog';
import { activityCategoryLocation, activityCategorySearch } from '../src/jobs/activityNavigation';
import { explorationLocation, explorationRouteSearch } from '../src/jobs/explorationNavigation';
import { logRouteSearch } from '../src/jobs/logNavigation';
import { validationRouteSearch } from '../src/jobs/validationNavigation';
import { AddressTooLong, MAX_ADDRESS_QUERY } from '../src/shared/addressLength';

const panels = [
  { panel: 'Activity', owned: '%61ctivityCategory=stages&activityCategory=plans', clear: (query: string) => activityCategorySearch(query, 'all') },
  { panel: 'Log', owned: '%6cog=first&log=second&logLine=7', clear: (query: string) => logRouteSearch(query, null) },
  { panel: 'Exploration', owned: 'explorationSource=1&%65xploration=report', clear: (query: string) => explorationRouteSearch(query, null) },
  { panel: 'Artifacts', owned: 'artifactCursor=page&%61rtifacts=run', clear: (query: string) => artifactRouteSearch(query, null) },
  { panel: 'Validation', owned: 'baselinePage=2&%76alidationCasePage=1', clear: (query: string) => validationRouteSearch(query, '') },
];

it.each(panels)('checks the final length when clearing $panel', ({ owned, clear }) => {
  const foreign = '?x=%7e&x='.padEnd(MAX_ADDRESS_QUERY, '~');
  expect(clear(foreign + '&' + owned)).toBe(foreign);
  expect(() => clear(foreign + '~&' + owned)).toThrow(AddressTooLong);
});

it.each(panels)('clearing $panel removes only its keys and preserves a saved selection at the query limit', ({ panel, owned, clear }) => {
  const saved = panel === 'Exploration' ? 'activityCategory=plans' : 'exploration=report';
  const query = ('?' + owned + '&' + saved + '&x&x=&space=+%20&&x=%7e%2f').padEnd(MAX_ADDRESS_QUERY, '~');
  const result = clear(query);
  expect(result).toBe(query.replace(owned + '&', ''));
  if (panel === 'Exploration') expect(activityCategoryLocation(result).group).toBe('plans');
  else expect(explorationLocation(result)).toEqual({ cases: null });
});

it('setting a category keeps literal tildes and encoded separators within the shared budget', () => {
  const selected = '&activityCategory=plans';
  const original = '?exploration=report&x=%26%3d'.padEnd(MAX_ADDRESS_QUERY - selected.length, '~');
  expect(activityCategorySearch(original, 'plans')).toBe(original + selected);
  expect(activityCategorySearch('', 'plans')).toBe('?activityCategory=plans');
});

it('clears oversized validation state when the remaining raw query fits', () => {
  const foreign = '?other=%FF&padding='.padEnd(4012, '~');
  const current = (foreign + '&validationPage=').padEnd(4110, '9');
  expect(validationRouteSearch(current, '')).toBe(foreign);
});
