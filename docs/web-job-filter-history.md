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

This advances selection preservation in #527 and filter history in #495. Their full original acceptance
criteria remain binding. Run/revision/workspace-tab URL state, comparisons, directory/row pagination,
restored scroll/focus across every resource and full packaged navigation acceptance are not completed by
the filter correction. The design contract remains docs/web-navigation.md; #495 and parent #167 stay open.

## Attempt artifact catalog

On attempt Overview and Evidence routes, the retained-artifact catalog keeps its documented Artifacts filter
in the attempt query: `artifacts=run|revision` records that the list was opened and whether it is limited to
the result revision, and `artifactCursor` carries the server's opaque page cursor. Opening the list, changing
the revision filter and paging push history; Refresh returns to the first page with replace. Back, Forward and
reload restore the selection and perform only its bounded catalog read; an entry without these keys shows the
unopened catalog and reads nothing. An invalid saved selection, or a revision scope for an attempt without a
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

Reading the report, opening the case list, filtering, paging and inspecting a case push history. Refresh replaces
the entry: refreshing the report closes its case list, and refreshing the case list returns to its first unfiltered
page. Back, Forward and reload restore the selection with only the bounded report read and one case-artifact read;
moving between pages, filters and inspected cases of an opened list reads nothing. An entry without these keys shows
the unread panel and reads nothing.

A selection saved for a different artifact digest than the current report names is explained in place, without a
case read, and the current artifact's cases are never shown in its place. Malformed or duplicated keys are ignored
with an explanation and no read. A source, page or case that the artifact does not have is reported and the list
falls back to all cases from the first page; it never selects a different case. In each case the next selection
replaces the entry instead of keeping it as a Back destination. A report without displayable case details says that
a saved case selection cannot be shown. Validation, artifact catalog and other attempt query keys are preserved.
The router-less embedding keeps the same selection in component state.

## Activity category

On the named Activity route, the live panel's observation category filter is `activityCategory`, one of `stages`,
`messages`, `plans`, `usage`, `tools` or `other`; All observations is the absent key. The filter applies to the
current page only, so a change replaces the entry rather than adding one. Back, Forward and reload return to the
chosen category, and choosing it starts no activity read. An unrecognized or duplicated saved value shows all
observations with an explanation and is replaced by the next change. The task digest input stays in the view and
never enters the address, consistent with saved activity windows. The combined Overview keeps both filters local.

## Attempt URL state summary

| Context | Where it lives | History |
| --- | --- | --- |
| Job, attempt, revision, file | Path segments | Push on navigation |
| Attempt tab (Overview, Activity, Evidence, Build log) | Path suffix: none, `/activity`, `/evidence`, `/logs` | Push on navigation |
| Library filters and page | `/` query, see above and [job pagination](web-job-pagination.md) | Push on submit and paging |
| Attempt history page | `J/runs?cursor=` | Push on paging |
| Saved activity window | `after`, `through`, optional `event` | Push on opening |
| Activity category | `activityCategory` | Replace |
| Validation observation and comparison | `validation*`, `baseline*`, `comparisonPage` ([navigation](web-navigation.md#saved-validation-observations-and-comparisons)) | Push on selection |
| Artifact catalog | `artifacts`, `artifactCursor` | Push; Refresh replaces |
| Exploration report and cases | `exploration`, `explorationArtifact`, `explorationSource`, `explorationPage`, `explorationCase` | Push; Refresh replaces |
| Source position, snapshot pin, search and comparison | Source route query ([navigation](web-navigation.md#first-source-observation-in-history)) | Push; first pin replaces |
| Structure search, kind and page | Structure route query | Push |

A stale attempt or revision id stays in the address and its links; the route shows its explicit unavailable state
and never substitutes another attempt or revision. The job overview has no tabs. The activity task digest, build-log
search text and the source preview's row window stay in the view. These controls are JSDOM route tests with an inert
transport; they do not claim physical scroll or focus restoration across resources.
