import { useState } from 'preact/hooks';
import { useLocation } from 'preact-iso/router';
import { AddressTooLong, ownsQuery, replaceOwnedQuery } from '../shared/addressLength';

/**
 * Exploration evidence state saved in an attempt address (#495). Only the public artifact digest and positions
 * within that exact artifact enter history: never case identities, reported sources, arguments or bytes, which
 * are untrusted producer data.
 */
const MODE_KEY = 'exploration', ARTIFACT_KEY = 'explorationArtifact', SOURCE_KEY = 'explorationSource',
  PAGE_KEY = 'explorationPage', CASE_KEY = 'explorationCase';
const KEYS = [MODE_KEY, ARTIFACT_KEY, SOURCE_KEY, PAGE_KEY, CASE_KEY] as const;
const SHA = /^[a-f0-9]{64}$/;
const INDEX = /^(0|[1-9][0-9]{0,4})$/;
const PAGE = /^[1-9][0-9]{0,3}$/;

/** Positions are zero-based indexes into the parsed artifact's sorted sources and cases; `page` is one-based. */
export type ExplorationCaseLocation = { artifactSha256: string; source: number | null; page: number; selected: number | null };
/** Null: the report was not read. `cases: null`: the report was read and its case list is closed. */
export type ExplorationLocation = { cases: ExplorationCaseLocation | null } | null;

function invalidLocation(): never { throw new Error('The saved exploration selection is invalid.'); }

function sameLocation(first: ExplorationLocation, second: ExplorationLocation): boolean {
  if (first === null || second === null) return first === second;
  const [a, b] = [first.cases, second.cases];
  if (a === null || b === null) return a === b;
  return a.artifactSha256 === b.artifactSha256 && a.source === b.source && a.page === b.page && a.selected === b.selected;
}

/** Read only the exploration keys; other attempt query state, such as validation or artifact selection, is left to its owner. */
export function explorationLocation(search: string): ExplorationLocation {
  // Over-long addresses without these keys are another owner's; with them, AddressTooLong is not an invalid selection.
  const params = ownsQuery(search, key => (KEYS as readonly string[]).includes(key));
  if (params === null) return null;
  if (KEYS.some(key => params.getAll(key).length > 1)) return invalidLocation();
  const mode = params.get(MODE_KEY), artifact = params.get(ARTIFACT_KEY), source = params.get(SOURCE_KEY),
    page = params.get(PAGE_KEY), selected = params.get(CASE_KEY);
  const caseKeys = [artifact, source, page, selected].some(value => value !== null);
  if (mode === null) return caseKeys ? invalidLocation() : null;
  if (mode === 'report') return caseKeys ? invalidLocation() : { cases: null };
  if (mode !== 'cases' || artifact === null || !SHA.test(artifact) || (source !== null && !INDEX.test(source))
    || (page !== null && !PAGE.test(page)) || (selected !== null && !INDEX.test(selected))) return invalidLocation();
  return { cases: { artifactSha256: artifact, source: source === null ? null : Number(source),
    page: page === null ? 1 : Number(page), selected: selected === null ? null : Number(selected) } };
}

/** Check a read against the live address, which can change before the router commits its new selection. */
export function ownsExplorationRead(pathname: string | null, artifactSha256?: string): boolean {
  if (pathname === null) return true;
  if (window.location.pathname !== pathname) return false;
  try {
    const saved = explorationLocation(window.location.search);
    return saved !== null && (artifactSha256 === undefined || saved.cases?.artifactSha256 === artifactSha256);
  } catch { return false; }
}

/** Replace only the exploration keys in the current attempt query; the first page and an unfiltered list are implicit. */
export function explorationRouteSearch(current: string, next: ExplorationLocation): string {
  const params = new URLSearchParams();
  if (next !== null) {
    params.set(MODE_KEY, next.cases === null ? 'report' : 'cases');
    if (next.cases !== null) {
      params.set(ARTIFACT_KEY, next.cases.artifactSha256);
      if (next.cases.source !== null) params.set(SOURCE_KEY, String(next.cases.source));
      if (next.cases.page !== 1) params.set(PAGE_KEY, String(next.cases.page));
      if (next.cases.selected !== null) params.set(CASE_KEY, String(next.cases.selected));
    }
  }
  const search = replaceOwnedQuery(current, key => KEYS.some(owned => owned === key), params);
  // A selection the parser would read differently (such as an out-of-range position) is refused, never saved.
  if (!sameLocation(explorationLocation(search), next)) return invalidLocation();
  return search;
}

export type ExplorationSelection = {
  /** False in the legacy embedding, which keeps the same selection in component state. */
  routed: boolean;
  pathname: string | null;
  saved: ExplorationLocation;
  /** The saved keys were malformed; they are ignored and the next selection replaces them. */
  invalid: boolean;
  /** Other attempt query state left no room for this selection; it was explained rather than dropped. */
  tooLong: boolean;
  /** The address carries a saved selection but is too long to be read; it is explained, never treated as invalid. */
  savedTooLong: boolean;
  /** The address query this selection was read from, for focus restoration after Back and Forward. */
  search: string;
  /** Increments on every explicit read, so Refresh reads again even when the address already holds its selection. */
  refresh: number;
  /**
   * Selecting pushes history; `replace` keeps the current entry. Only `reread` (Read or Refresh) repeats a read.
   * Returns false when the selection was refused, so a control can show the applied selection again.
   */
  select: (next: ExplorationLocation, options?: { replace?: boolean; reread?: boolean }) => boolean;
};

/**
 * Inside the routed workbench the exploration report, its case list, source filter, page and inspected case live in
 * the attempt URL, so Back, Forward and reload restore them. The legacy embedding has no router.
 */
export function useExplorationSelection(): ExplorationSelection {
  const route = useLocation();
  const [local, setLocal] = useState<ExplorationLocation>(null);
  const [refresh, setRefresh] = useState(0);
  const [overflow, setOverflow] = useState<string | null>(null);
  if (!route.url) {
    return { routed: false, pathname: null, saved: local, invalid: false, tooLong: false, savedTooLong: false, search: '', refresh, select: (next, options = {}) => {
      setLocal(next); if (options.reread) setRefresh(value => value + 1);
      return true;
    } };
  }
  const address = new URL(route.url, window.location.origin);
  let saved: ExplorationLocation = null, invalid = false, savedTooLong = false;
  try { saved = explorationLocation(address.search); }
  catch (failure: unknown) { if (failure instanceof AddressTooLong) savedTooLong = true; else invalid = true; }
  return { routed: true, pathname: address.pathname, saved, invalid, tooLong: overflow === address.search, savedTooLong, search: address.search, refresh, select: (next, options = {}) => {
    // A late activation from a view the user already left must not rewrite another address.
    if (window.location.pathname !== address.pathname) return false;
    const current = window.location.search;
    let present: ExplorationLocation = null, broken = false;
    try { present = explorationLocation(current); } catch { broken = true; }
    // Compare the parsed selection, not the raw query, whose key order other owners may change.
    if (!broken && sameLocation(present, next)) {
      setOverflow(null); if (options.reread) setRefresh(value => value + 1); return true;
    }
    let search: string;
    // Other attempt query state can leave no room for these keys; explain it rather than drop that state.
    try { search = explorationRouteSearch(current, next); } catch { setOverflow(current); return false; }
    setOverflow(null);
    if (options.reread) setRefresh(value => value + 1);
    // An invalid saved selection is replaced rather than kept as a Back destination.
    route.route(`${address.pathname}${search}`, options.replace === true || broken);
    return true;
  } };
}
