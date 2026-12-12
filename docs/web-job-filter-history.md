# Submitted job filters and browser history

Submitting a different valid library filter or explicitly resetting valid filters creates a history entry.
Back and Forward restore the complete documented filter selection and perform only the bounded list read.
An unchanged submitted URL does not add a duplicate entry. Resetting invalid saved filters keeps the
landed dashboard behaviour: Back returns to the invalid entry and its visible recovery without a read.
Typing a draft, background refresh and rejected validation do not add entries. Existing cancellation rejects
late results from a filter selection abandoned through browser history.

The production behaviour is the landed dashboard filter history; three synthetic JSDOM/client controls cover
all six filter fields and result identity through Back/Forward, reversible reset and duplicate submission, and
a pending read completed after Back. No actual service, native process, provider,
authenticated session or browser is started by those controls. Original commands, bounds, native fixtures,
assertions and bundle budgets remain unchanged. Qualification uses ordinary Actions on the exact source.

This advanced selection preservation in #527 and filter history in #495. The design contract remains
docs/web-navigation.md. The table below records the URL state implemented for current attempt views.
URL state for the Revisions and Git routes moves to #583 with those routes, and the job Artifacts catalog to #551; the attempt artifact list keeps its own keys below. Parent #167 tracks its other
children.

## Attempt artifact catalog

On attempt Overview and Evidence routes, the retained-artifact catalog keeps its documented Artifacts filter
in the attempt query: `artifacts=run|revision` records that the list was opened and whether it is limited to
the result revision, and `artifactCursor` carries the server's opaque page cursor. Opening the list, changing
the revision filter and paging push history; Refresh returns to the first page with replace. Back, Forward and
reload restore the selection and perform only its bounded catalog read; an entry without these keys shows the
unopened catalog and reads nothing. If Back closes the list while a row or page control has focus, the List retained artifacts button takes focus. Focus in another panel stays there when a catalog read settles. An invalid saved selection, or a revision scope for an attempt without a
result revision, is explained in place without a read and replaced when the list is opened again. Other attempt
query keys, including the validation selection, are preserved. The router-less embedding keeps the selection in
component state. The attempt tab (Overview, Activity, Evidence, Logs), run and revision are path segments.

## Exploration evidence and retained cases

On attempt Overview and Evidence routes, the exploration panel keeps its context in the attempt query.
`exploration=report` records that the exploration report was read. `exploration=cases` with
`explorationArtifact={sha256}` records that its retained case list was opened for that exact artifact digest;
`explorationSource`, `explorationPage` and `explorationCase` add the source filter, the one-based page and the
inspected case. Sources and cases are zero-based positions within that digest's parsed artifact (sources in
sorted order). Case identities, reported sources, arguments and bytes are untrusted producer data and never enter
the address. The first page and an unfiltered list are implicit.

Reading the report, opening the case list, filtering and paging push history. Inspecting a case keeps the page and
filter, so it replaces the entry, and a run of inspections takes one Back. Refresh replaces the entry: refreshing the
report closes its case list, and refreshing the case list returns to its first unfiltered page. Back, Forward and reload restore the selection with only the bounded report read and one case-artifact read;
moving between pages, filters and inspected cases of an opened list reads nothing. An entry without these keys shows
the unread panel and reads nothing.

A selection saved for a different artifact digest than the current report names is explained in place, without a
case read, and the current artifact's cases are never shown in its place. Malformed or duplicated keys are ignored
with an explanation and no read. A source, page or case that the artifact does not have is reported and the list
falls back to all cases from the first page; it never selects a different case. In each case the next selection
replaces the entry instead of keeping it as a Back destination. A report without displayable case details says that
a saved case selection cannot be shown, and a record whose case details were omitted reports a saved source, page or
case it cannot apply next to the omitted-details status. Validation, artifact catalog and other attempt query keys are preserved.
The router-less embedding keeps the same selection in component state.

## Activity category

On the attempt Overview and Activity routes, the live panel's observation category filter is `activityCategory`,
one of `stages`, `messages`, `plans`, `usage`, `tools` or `other`; All observations is the absent key. Each route
keeps its own value. The filter applies to the current page only, so a change replaces the entry rather than adding
one. Back, Forward and reload return to the chosen category, and choosing it starts no activity read. An
unrecognized or duplicated saved value shows all observations with an explanation and is replaced by the next
change. The task digest input stays in the view and never enters the address, consistent with saved activity
windows. The router-less embedding keeps both filters in component state.

## Build log position

On the Build log route, a deliberately opened position is `log={sha256}` (the recording's SHA-256) with
`logLine={n}` (a one-based line). Opening an earlier range saves its first line, and going to a whole-log search
result saves that line; both push history. A position the address has no room for is refused before any lines are
read, so the visible range, find and scroll stay as they were. An earlier range is refused only when none of its
possible first lines would fit; when only some would, the first line returned decides before the window changes. A
search-result line beyond the server's range is refused with that reason. Going to the newest lines from a saved
position pushes one entry after the tail read, including when the recording changed or the log is missing or oversized.
Back can then reopen the saved position. Following new lines, including while the log is still missing, replaces the entry without a position, removing
malformed log keys as well and keeping every other query key. Loading later lines and scrolling do not add entries. The whole-log
search text and the in-page find never enter the address.

Back and Forward to a different query pause following and clear Find in loaded lines, including when the
restored entry shows the newest lines. Traversing duplicate entries with an already loaded window keeps the
reader's draft, focus and loaded lines.

Back, Forward and reload to a saved position read that exact recording again from ten lines before the saved line and scroll to it.
Restoring clears the previous entry's lines first, so a failed read shows its error and Retry, and Retry reads the
saved position again. A recording with other bytes is reported with both digests and none of its lines are shown in
place of the saved position; an explicit control opens the newest lines of the current log and replaces the entry. A
line the recording does not have, and an unavailable or oversized log, are reported explicitly. A malformed saved
position, including a line beyond the server's nine-digit range, is explained and the newest lines are shown without a
retry.

## Address length

Every owner of attempt query state reads and writes at most 4,096 characters of query text. A query that carries none
of an owner's keys is absent state for that owner, however long, and is never reported as an invalid selection. A
saved selection in an over-long query is explained as too long to read, and nothing is read for it. A change that
would take the query past the limit is refused in place: the address, the entry, the current panel and the
control's shown value stay as they were, with an explanation, however many times it is tried. This applies to the exploration, Activity window and category, build-log position,
artifact catalog and validation keys.

## Focus after Back and Forward

A pathname change moves focus to the route heading, as the [navigation contract](web-navigation.md#history-traversal-and-heading-focus)
describes. After a pathname Back or Forward the heading still takes focus without scrolling over the browser's restored
viewport. If the restored entry was saved scrolled below it, the heading is then revealed with the least scrolling, so
it is always focused and in view. Back and Forward between entries of one route re-render it in place instead. When such a traversal
removes or disables the focused control, focus moves to a surviving control and scrolls it into view. A control that
survives keeps focus. The shell captures the departing control and address on popstate before the router renders.
The panel uses that capture once the restored entry's own read settles. Moving focus elsewhere or pressing
on the page cancels the handoff. Each entry's scroll position is restored by the browser, so after a Back or
Forward between entries of one attempt route, a surviving focused element that ends up off screen is scrolled back
into view with the least movement. In the exploration case list, focus lands on the inspected case, the page control leading back to the
entry just left, the source filter, or Read retained case details once the list closes. In the evidence panel it
lands on Read exploration evidence. In the build log it lands on the log lines. Between a saved Activity window and
live activity, which swap the whole panel, it lands on the restored panel's first available control. Read and Refresh controls that a
browser blurred while they were disabled for their read get focus back once it settles.

## Attempt URL state summary

| Context | Where it lives | History |
| --- | --- | --- |
| Job, attempt, revision, file | Path segments | Push on navigation |
| Attempt tab (Overview, Activity, Evidence, Build log) | Path suffix: none, `/activity`, `/evidence`, `/logs` | Push on navigation |
| Library filters and page | `/` query, see above and [job pagination](web-job-pagination.md) | Push on submit and paging |
| Attempt history page | `J/runs?cursor=` | Push on paging |
| Saved activity window (Activity) | `after`, `through`, optional `event` | Push on opening |
| Activity category (Overview and Activity) | `activityCategory` | Replace |
| Build log position (Build log) | `log`, `logLine` | Push; following replaces |
| Validation observation and comparison | `validation*`, `baseline*`, `comparisonPage` ([navigation](web-navigation.md#saved-validation-observations-and-comparisons)) | Push on selection |
| Artifact catalog | `artifacts`, `artifactCursor` | Push; Refresh replaces |
| Exploration report and cases (Overview and Evidence) | `exploration`, `explorationArtifact`, `explorationSource`, `explorationPage`, `explorationCase` | Push; inspecting and Refresh replace |
| Source file position and snapshot pin | `byte`, `line`; `sourceSha256`, `metadataVersion` ([navigation](web-navigation.md#first-source-observation-in-history)); fragments stay with the browser | Push; first pin replaces |
| Source directory page, search and comparison | Directory `cursor`; search `q`, `match`, `case`, `directory`, `path`; comparison route | Push |
| Structure filters, sort, kind and page | Function `sort`, `order`, `search`, `status`, `evidence`, `ownership`, `module`, `cursor`; module `kind`, `cursor` | Push |

A stale attempt or revision id stays in the address and its links; the route shows its explicit unavailable state
and never substitutes another attempt or revision. The job overview has no tabs. The activity task digest, build-log
search text and the source preview's row window stay in the view. The JSDOM route tests use an inert transport; the
packaged history journey in pinned Chrome exercises exploration, Activity and log history with keyboard
input. The focused cross-engine check exercises Back and Forward between Activity panels with the Navigation
API disabled. The browser restores the viewport and the workbench reveals a focused target that falls outside it.
