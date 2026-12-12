import { appCopy as copy } from '../copy/shell';
import { sourceTitleCopy } from '../copy/sourceTitles';
import { structureTitles } from '../copy/structureTitles';
import { message as displayMessage, textMessage } from '../shared/messages';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'preact/hooks';
import { LocationProvider, Route, Router, useLocation } from 'preact-iso/router';
import { NotFound } from '../routes/NotFound';
import { TraversalCapture } from '../shared/traversalCapture';
import { ViewBoundary } from '../shared/ViewBoundary';
import { AssetRecoveryNotice, BuildMismatchNotice } from '../shared/AssetRecoveryNotice';
import { createReloadGuard } from './reloadGuard';
import type { ReloadGuard } from './reloadGuard';
import { useSession } from '../session/useSession';
import { PrivateSessionContext } from '../session/PrivateTransport';
import { SessionStatus } from '../session/SessionStatus';
import { useBrowserAvailability } from '../session/useBrowserAvailability';
import type { BrowserSession } from '../session/session';
import { lazyRoute } from '../shared/LazyRoute';
import { createAssetRecovery, observeAssetFailures } from './assetRecovery';
import type { AssetRecovery } from './assetRecovery';
import { UNKNOWN_BUILD } from './buildIdentity';
import type { BuildIdentity } from './buildIdentity';
import { appPath } from './paths';
import { DisplayPreferences } from './DisplayPreferences';
import mark from './mark.svg';

type ShellProps = {
  basePath: string;
  guard: ReloadGuard;
  identity: BuildIdentity;
  recovery: AssetRecovery;
  reload: () => void;
  session: BrowserSession | null;
};

/** Browser connectivity is a hint; it never establishes freshness or server-work lifetime. */
function ConnectionNotice({ availability }: { availability: ReturnType<typeof useBrowserAvailability> }) {
  if (!availability.hasBeenOffline) return null;
  // A labelled section holds the notice; the named status region wraps only the changing message (#1896).
  return <section class="connection-notice notice" aria-labelledby="connection-notice-heading">
    <div role="status" aria-label={copy.connectionStatus}>
    <h2 id="connection-notice-heading">{availability.online ? copy.refreshLoadedInformation : copy.browserReportsOffline}</h2>
    <p>{availability.online
      ? copy.theBrowserReportsAConnectionAgainPreviouslyLoadedInformationMay
      : copy.previouslyLoadedInformationMayBeOutOfDateReconnectAnd}</p>
    {!availability.online && <p>{copy.serverWorkMayContinueWhileThisPageIsDisconnected}</p>}
    </div>
  </section>;
}

/** Scroll a still-focused heading into view only when the restored viewport left it off screen. */
function revealIfHidden(heading: HTMLElement) {
  if (document.activeElement !== heading || !heading.isConnected) return;
  const rect = heading.getBoundingClientRect();
  if (rect.height > 0 && rect.bottom > 0 && rect.top < window.innerHeight) return;
  heading.scrollIntoView?.({ block: 'nearest' });
}

function Shell({ basePath, guard, identity, recovery, reload, session }: ShellProps) {
  const sessionState = useSession(session);
  const availability = useBrowserAvailability();
  const wasOnline = useRef(availability.online);
  useEffect(() => {
    if (!availability.online) {
      wasOnline.current = false;
      return;
    }
    if (wasOnline.current) return;
    wasOnline.current = true;
    if (!session) return;
    const timer = setTimeout(() => { void session.revalidate(); }, 250 + Math.random() * 1000);
    return () => clearTimeout(timer);
  }, [availability.online, session]);
  // Every route, including the workspace landing page, loads on demand so the initial
  // closure stays the shell, session and transport (#622).
  const Home = useMemo(() => lazyRoute(() => import('../routes/Home'), recovery), [recovery]);
  const UploadPage = useMemo(() => lazyRoute(() => import('../routes/UploadPage'), recovery), [recovery]);
  const Job = useMemo(() => lazyRoute(() => import('../routes/Job'), recovery), [recovery]);
  const RunHistory = useMemo(() => lazyRoute(() => import('../routes/RunHistory'), recovery), [recovery]);
  const Run = useMemo(() => lazyRoute(() => import('../routes/Run'), recovery), [recovery]);
  const Runtime = useMemo(() => lazyRoute(() => import('../routes/Runtime'), recovery), [recovery]);
  const Sources = useMemo(() => lazyRoute(() => import('../routes/Sources'), recovery), [recovery]);
  const Structure = useMemo(() => lazyRoute(() => import('../routes/Structure'), recovery), [recovery]);
  const location = useLocation();
  const main = useRef<HTMLElement>(null);
  const navigation = useRef<HTMLElement>(null);
  const navigationToggle = useRef<HTMLButtonElement>(null);
  const pendingNavigationFocus = useRef<'toggle' | 'link' | null>(null);
  const focusedPath = useRef<string | null>(null);
  // One re-check after the traversal's task, for a viewport the browser restores after this render.
  const revealTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useLayoutEffect(() => () => { if (revealTimer.current !== null) clearTimeout(revealTimer.current); }, []);
  // A history traversal keeps the viewport restored by the browser. Route focus
  // still announces its heading, without scrolling that heading into view again.
  // This child mounts its layout effect before LocationProvider installs the router's popstate listener.
  // Later mounts (including lazy routes) can therefore capture the departing DOM in all engines.
  const captures = useMemo(() => new Set<() => void>(), []);
  const historyFocusPath = useRef<string | null>(null);
  useLayoutEffect(() => {
    const traversed = () => {
      for (const capture of captures) capture();
      historyFocusPath.current = window.location.pathname.replace(/\/+$/g, '') || '/';
    };
    window.addEventListener('popstate', traversed, true);
    return () => window.removeEventListener('popstate', traversed, true);
  }, [captures]);
  const [loading, setLoading] = useState(false);
  const [narrowNavigation, setNarrowNavigation] = useState(() => window.matchMedia?.('(width < 48rem)').matches ?? false);
  const [navigationOpen, setNavigationOpen] = useState(false);
  const homePath = appPath(basePath, '/');
  const runtimePath = appPath(basePath, '/runtime');
  const atHome = location.path === (basePath || '/') || location.path === homePath;
  const uploadPath = appPath(basePath, '/upload');
  const isJob = location.path.startsWith(`${basePath}/jobs/`) && location.path.slice(`${basePath}/jobs/`.length).indexOf('/') < 0;
  const isRun = location.path.startsWith(`${basePath}/jobs/`) && /\/runs\/[^/]+$/.test(location.path);
  const isRunActivity = location.path.startsWith(`${basePath}/jobs/`) && /\/runs\/[^/]+\/activity$/.test(location.path);
  const isRunEvidence = location.path.startsWith(`${basePath}/jobs/`) && /\/runs\/[^/]+\/evidence$/.test(location.path);
  const isRunLogs = location.path.startsWith(`${basePath}/jobs/`) && /\/runs\/[^/]+\/logs$/.test(location.path);
  const isHistory = location.path.startsWith(`${basePath}/jobs/`) && /^[^/]+\/runs$/.test(location.path.slice(`${basePath}/jobs/`.length));
  const isSourceDirectory = new RegExp(`^${basePath}/jobs/[^/]+/runs/[^/]+/revisions/[^/]+/sources/[^/]+$`).test(location.path);
  const isSourceFile = new RegExp(`^${basePath}/jobs/[^/]+/runs/[^/]+/revisions/[^/]+/source-files/[^/]+$`).test(location.path);
  const isSourceSearch = new RegExp(`^${basePath}/jobs/[^/]+/runs/[^/]+/revisions/[^/]+/source-search$`).test(location.path);
  const isSourceDiff = new RegExp(`^${basePath}/jobs/[^/]+/runs/[^/]+/revisions/[^/]+/source-diff$`).test(location.path);
  const isSourceFileDiff = new RegExp(`^${basePath}/jobs/[^/]+/runs/[^/]+/revisions/[^/]+/source-diff/file$`).test(location.path);
  const structure = new RegExp(`^${basePath}/jobs/[^/]+/runs/[^/]+/revisions/[^/]+/(functions|modules|globals|types)(/[^/]+)?$`).exec(location.path);
  const structureTitle = !structure ? null : structure[2] === undefined
    ? (structure[1] === 'functions' ? structureTitles.functions : structure[1] === 'modules' ? structureTitles.modules : null)
    : ({ functions: structureTitles.function, globals: structureTitles.global, types: structureTitles.type,
      modules: structureTitles.module } as Record<string, string>)[structure[1] ?? ''] ?? null;
  const pageTitle = atHome ? copy.jobs : location.path === uploadPath ? copy.uploadABinary
    : location.path === runtimePath ? copy.runtimeStatus : isJob ? copy.jobOverview
      : isRunActivity ? copy.attemptActivity : isRunEvidence ? copy.attemptEvidence : isRunLogs ? copy.attemptLogs
        : isRun ? copy.workflowAttempt : isHistory ? copy.attemptHistory
      : isSourceDirectory ? sourceTitleCopy.title : isSourceFile ? sourceTitleCopy.fileTitle : isSourceSearch ? sourceTitleCopy.searchTitle
        : isSourceDiff ? sourceTitleCopy.diffTitle : isSourceFileDiff ? sourceTitleCopy.fileDiffTitle : structureTitle ?? copy.pageUnavailable;

  function focusRouteHeading(url: string) {
    const path = new URL(url, window.location.origin).pathname.replace(/\/+$/g, '') || '/';
    const currentPath = window.location.pathname.replace(/\/+$/g, '') || '/';
    const routePath = location.path.replace(/\/+$/g, '') || '/';
    if (path !== routePath || path !== currentPath) return;
    if (focusedPath.current === path) {
      historyFocusPath.current = null;
      return;
    }
    const heading = main.current?.querySelector('h1');
    if (!heading) return; // A lazy route will call viewReady after its heading commits.
    if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
    const traversed = historyFocusPath.current === path;
    heading.focus({ preventScroll: traversed || recovery.snapshot() !== 'ready' });
    historyFocusPath.current = null;
    focusedPath.current = path;
    // The browser's restored viewport is kept when the heading is visible in it. An entry saved scrolled below its
    // heading would otherwise leave the focused heading off screen, so it is revealed with the least scrolling (#495).
    if (traversed) {
      revealIfHidden(heading);
      if (revealTimer.current !== null) clearTimeout(revealTimer.current);
      revealTimer.current = setTimeout(() => { revealTimer.current = null; revealIfHidden(heading); }, 0);
    }
  }

  const lastRoutePath = useRef<string | null>(null);
  useLayoutEffect(() => {
    document.title = textMessage(copy.documentTitle, { page: pageTitle });
    setNavigationOpen(false);
    // A new route has not had its heading focused yet, even when a quick Back returns to the path focused before it
    // and the route in between never rendered its heading (#495).
    if (lastRoutePath.current !== location.path) { focusedPath.current = null; lastRoutePath.current = location.path; }
    focusRouteHeading(location.url);
  }, [pageTitle, location.path]);

  useLayoutEffect(() => {
    const media = window.matchMedia?.('(width < 48rem)');
    if (!media) return;
    const update = () => {
      const active = document.activeElement;
      if (media.matches && navigation.current?.contains(active)) pendingNavigationFocus.current = 'toggle';
      else if (!media.matches && active === navigationToggle.current) pendingNavigationFocus.current = 'link';
      setNavigationOpen(false);
      setNarrowNavigation(media.matches);
    };
    media.addEventListener('change', update);
    update();
    return () => media.removeEventListener('change', update);
  }, []);

  useLayoutEffect(() => {
    const pending = pendingNavigationFocus.current;
    pendingNavigationFocus.current = null;
    if (pending === 'toggle') navigationToggle.current?.focus({ preventScroll: true });
    if (pending === 'link') {
      const link = navigation.current?.querySelector<HTMLAnchorElement>('a[aria-current="page"]')
        ?? navigation.current?.querySelector<HTMLAnchorElement>('a[href]');
      link?.focus({ preventScroll: true });
    }
  }, [narrowNavigation]);

  function viewReady(url: string) {
    setLoading(false);
    focusRouteHeading(url);
  }

  return (
    <TraversalCapture.Provider value={captures}>
      <a class="skip-link" href="#main" onClick={() => main.current?.focus()}>{copy.skipToContent}</a>
      <header class="app-header">
        <a class="brand" href={homePath} aria-label={copy.decompWorkbenchHome}>
          <img src={mark} alt="" width="28" height="28" />
          <span>{displayMessage(copy.brand, { wordmark: <strong>{copy.workbench}</strong> })}</span>
        </a>
        <span class="build-label">{copy.earlyPreview}</span>
        <DisplayPreferences />
        {session && <SessionStatus session={session} placement="header" />}
      </header>
      <AssetRecoveryNotice recovery={recovery} identity={identity} reload={reload} guard={guard} />
      {sessionState?.status === 'authenticated' && <BuildMismatchNotice identity={identity} serverBuild={sessionState.runtime.uiBuildId}
        reload={reload} guard={guard} />}
      <ConnectionNotice availability={availability} />
      {session && <SessionStatus session={session} placement="page" />}
      <div class="app-layout">
        <nav class="app-nav" aria-label={copy.mainNavigation} ref={navigation} onKeyDown={event => {
          if (narrowNavigation && navigationOpen && event.key === 'Escape') {
            event.preventDefault();
            setNavigationOpen(false);
            navigationToggle.current?.focus();
          }
        }}>
          <button class="navigation-toggle" type="button" ref={navigationToggle} hidden={!narrowNavigation}
            aria-controls="main-navigation-links" aria-expanded={navigationOpen}
            onClick={() => setNavigationOpen(current => !current)}>{copy.navigation}</button>
          <div id="main-navigation-links" hidden={narrowNavigation && !navigationOpen} onClick={event => {
            if (narrowNavigation && navigationOpen && !event.defaultPrevented && !event.ctrlKey && !event.metaKey && !event.shiftKey
              && !event.altKey && event.button === 0 && event.target instanceof Element
              && event.target.closest('a[href]')) {
              setNavigationOpen(false);
              navigationToggle.current?.focus();
            }
          }}>
            <a href={homePath} aria-current={atHome ? 'page' : undefined}>{copy.workspace}</a>
            <a href={uploadPath} aria-current={location.path === uploadPath ? 'page' : undefined}>{copy.upload}</a>
            <a href={runtimePath} aria-current={location.path === runtimePath ? 'page' : undefined}>{copy.runtimeStatus}</a>
          </div>
        </nav>
        <main id="main" ref={main} tabIndex={-1} aria-busy={loading}>
          <p class="sr-only" role="status">{loading ? copy.openingView : ''}</p>
          {!atHome && <nav aria-label={copy.breadcrumbs}>
            <ol class="breadcrumbs"><li><a href={homePath}>{copy.allJobs}</a></li><li aria-current="page">{pageTitle}</li></ol>
          </nav>}
          <ViewBoundary key={location.path}>
            <Router onLoadStart={() => setLoading(true)} onLoadEnd={viewReady} onRouteChange={viewReady}>
              <Route path={homePath} component={Home} basePath={basePath} session={session} />
              <Route path={uploadPath} component={UploadPage} basePath={basePath} session={session} />
              <Route path={runtimePath} component={Runtime} identity={identity} session={session} basePath={basePath} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/sources/:directoryId`} component={Sources} resource="directory" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/source-files/:fileId`} component={Sources} resource="file" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/source-search`} component={Sources} resource="search" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/source-diff`} component={Sources} resource="diff" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/source-diff/file`} component={Sources} resource="file-diff" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/functions`} component={Structure} view="functions" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/modules`} component={Structure} view="modules" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/modules/:selector`} component={Structure} view="module" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/functions/:selector`} component={Structure} view="function" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/globals/:selector`} component={Structure} view="global" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/revisions/:revisionId/types/:selector`} component={Structure} view="type" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs`} component={RunHistory} basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/activity`} component={Run} view="activity" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/evidence`} component={Run} view="evidence" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId/logs`} component={Run} view="logs" basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId/runs/:runId`} component={Run} basePath={basePath} session={session} />
              <Route path={`${basePath}/jobs/:jobId`} component={Job} basePath={basePath} session={session} />
              <Route default component={NotFound} homePath={homePath} />
            </Router>
          </ViewBoundary>
        </main>
      </div>
      <footer class="app-footer">{copy.sourceAndValidationEvidenceStayConnectedToTheirRevision}</footer>
    </TraversalCapture.Provider>
  );
}

export function App({ basePath = '', identity = UNKNOWN_BUILD, recovery: suppliedRecovery, reload = () => window.location.reload(), session = null, reloadGuard }: {
  basePath?: string;
  reloadGuard?: ReloadGuard;
  identity?: BuildIdentity;
  recovery?: AssetRecovery;
  reload?: () => void;
  session?: BrowserSession | null;
}) {
  const ownedRecovery = useMemo(createAssetRecovery, []);
  const ownedGuard = useMemo(() => createReloadGuard(basePath), [basePath]);
  const guard = reloadGuard ?? ownedGuard;
  // A page that loaded a build other than the one a reload left has converged.
  useLayoutEffect(() => { guard.settle(identity.uiBuildId); }, [guard, identity.uiBuildId]);
  const recovery = suppliedRecovery ?? ownedRecovery;
  useLayoutEffect(() => observeAssetFailures(window, recovery), [recovery]);
  return (
    <ViewBoundary>
      <LocationProvider scope={`${basePath}/`}>
        <PrivateSessionContext.Provider value={session}>
          <Shell basePath={basePath} guard={guard} identity={identity} recovery={recovery} reload={reload} session={session} />
        </PrivateSessionContext.Provider>
      </LocationProvider>
    </ViewBoundary>
  );
}
