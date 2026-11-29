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

## Job artifact catalog

`J/artifacts` lists the same fixed, server-authorized families for every attempt of the job, or for one attempt
and optionally its result revision. Its query holds only opaque identifiers and the server cursor, in this
order: `run`, `revision` (valid only with `run`), `cursor` and `artifact`, the inspected catalog entry. Any other,
repeated or malformed key makes the whole saved address invalid: it is explained in place, nothing is read, and
**Show the full artifact catalog** replaces the entry. The route reads its catalog page on open; the inspected
artifact is a separate bounded detail read that re-hashes its bytes against the saved identity.

Filtering by attempt or revision, clearing the filter, paging and inspecting or closing an artifact are links
that push history. Filtering drops the page cursor; paging keeps the inspected artifact. Refresh returns to the
first page with replace and reads the list and the inspected artifact again. An expired or rejected cursor is
explained and **Return to the first page** replaces the entry. Back, Forward and reload restore the exact
filter, page and selection, and perform only the reads whose keys changed: closing or reopening the inspected
artifact never reads the list again.

Stale identities are never substituted. An attempt or revision the server no longer records for this job is
named in the explanation and the list stays empty; widening to every attempt is an explicit, pushed choice.
A saved artifact the server no longer retains, or whose bytes changed since it was listed, is named in the
explanation without showing other bytes in its place. A saved artifact outside the current filter is still
opened by its identity, with a note that it belongs to another attempt. Every entry states whether it is an
available file with an observed digest or an inventory-checked file; neither is a validated artifact.
The `kind` family filter named in the `docs/web-navigation.md` route matrix is not offered: the catalog API
does not filter by family, and filtering a bounded page in the browser would misstate what the page contains.
