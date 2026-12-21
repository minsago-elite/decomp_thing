"""Project pinned synthetic sources into masked forms and restricted routing."""

from __future__ import annotations

from .common import FORMAT, QUESTIONS, REVIEWERS, form_id, scope_identity, source_identities


def build(source: dict, source_sha: str) -> tuple[dict, dict]:
    identities = source_identities(source, source_sha)
    packets = {reviewer: {} for reviewer in REVIEWERS}
    routing = {reviewer: {} for reviewer in REVIEWERS}
    for case in source["cases"]:
        caller = case["caller"]
        ranges = source["ownership"]["layout"]["ranges"].get(str(caller), [])
        notes = source["ownership"]["notes"]["ranges"].get(str(caller))
        domain = scope_identity(identities["link"]["imageSha256"], ranges)
        gaps = []
        if case["state"] in {"endpoint-only", "unknown-extent"}:
            gaps.append(case["state"])
        if not ranges:
            gaps.append("missing-scope")
        if notes != ranges:
            gaps.append("unconfirmed-ownership")
        if not source["relocations"]["complete"]:
            gaps.append("unknown-relocations")
        competing = [
            extent for ledger in source["ownership"].values()
            for owner, extents in ledger["ranges"].items() if owner != str(caller)
            for extent in extents
        ]

        fragments = []
        for lo, hi in ranges:
            ambiguous = any(a < hi and lo < b for a, b in competing)
            if ambiguous:
                gaps.append("competing-owner")
            section = next(s for s in source["image"]["sections"] if
                           s["start"] <= lo and hi <= s["start"] + len(s["hex"]) // 2)
            start = 2 * (lo - section["start"])
            fragments.append({
                "start": lo - caller,
                "end": hi - caller,
                "bytes": section["hex"][start:start + 2 * (hi - lo)],
                "boundaries": [[at - caller, size] for at, size in source["boundaries"]["rows"]
                               if lo <= at < hi and at + size <= hi],
                "unstable": [[max(lo, a) - caller, min(hi, b) - caller]
                             for a, b in source["relocations"]["unstable"]
                             if max(lo, a) < min(hi, b)],
                "ownershipConfirmed": not ambiguous and [lo, hi] in (notes or []),
            })

        for reviewer in REVIEWERS:
            key = form_id(source, reviewer, case["id"])
            state = "withheld" if case["state"] == "withheld" else "available"
            routing[reviewer][key] = {"case": case["id"], "scopeSha256": domain, "state": state}
            if state == "available":
                packets[reviewer][key] = {
                    "formId": key,
                    "scopeSha256": domain,
                    "target": case["target"] - caller,
                    "fragments": fragments,
                    "gaps": sorted(set(gaps)),
                    "questions": list(QUESTIONS),
                }
    return {"format": FORMAT, "reviewers": packets}, {
        "format": FORMAT, "identities": identities, "crosswalk": routing,
    }
