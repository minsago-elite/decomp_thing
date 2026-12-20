#!/usr/bin/env python3
"""Offline overlap of the historical GCC call-pair claims and the machine witnesses.

Development observation only (#2134, part of #2123). It reuses the verified
measurement of ``call_pair_development`` (#2131), reads the same retained
machine report and bound historical model after their identity checks, and
cross-tabulates the two populations by distinct directed pair. It captures and
analyses nothing new, adds no labels, never changes a reference label and reads
no held-out data. A witness shared with a historical claim says only that both
name the same endpoint pair: it does not establish site identity, behavior,
accuracy or completeness. The historical v2 semantics stay apart from the
``cpe-v1`` research protocol.

The analysis core (``analyze``) is pure over plain records so that every control
runs on small synthetic cases; ``measure_overlap`` binds it to the retained
evidence.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Iterable

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from oracle.gcc import call_pair_development as dev  # noqa: E402
from oracle.gcc.bound_recovered_model import load_bound_stripped_model  # noqa: E402
from oracle.gcc.report_accuracy_coverage import CoverageError  # noqa: E402

REPORT_ID = "gcc-driver-call-pair-overlap-v1"
POSITIVE = "positive-internal-exact-start"
Pair = tuple[int, int]

# Reference status of a distinct directed pair. ``outside-recovery`` is a machine
# witness that no historical record names, ``missing-known`` a known positive the
# historical recovery never produced.
STATUSES = ("matched", "unknown", "fabricated", "excluded", "missing-known", "outside-recovery")
KNOWN = ("matched", "missing-known")                 # DWARF-known positives
ELIGIBLE = ("matched", "unknown", "fabricated")      # scored recovered pairs
CLASSES = ("no-root", "clean", "ownership", "traversal", "both")
POLICIES = (("all-roots", ()), ("omit-ownership", ("ownership",)),
            ("omit-traversal", ("traversal",)), ("omit-either", ("ownership", "traversal")))

# Totals recorded in #2134 and the #2123 notes it reproduces.
EXPECTED = {
    "roots": 3430, "rootsWithoutSites": 891, "rootsWithoutRva": 1, "eligibleCallerStarts": 3284,
    "rootsOutsideCallerScope": 146, "rootsWithOwnershipProblems": 12, "rootsWithTraversalStops": 695,
    "witnessPairs": 6417, "witnessMatched": 5309, "witnessUnknown": 1077, "witnessOutsideRecovery": 31,
    "witnessOutsideKnown": 1108, "knownPositives": 5536, "unknownClaims": 1358,
    "knownWithoutWitness": 227, "unknownWithoutWitness": 281, "excludedPairs": 2011,
    "excludedPairsWithoutRoot": 6, "excludedCallersWithoutRoot": 2, "eligibleClaims": 6894,
}
# Per policy: roots left, eligible callers, eligible claims, known witnessed, unknown witnessed, witness pairs, witnesses outside.
EXPECTED_POLICY = {
    "all-roots": (3430, 3284, 6894, 5309, 1077, 6417, 31),
    "omit-ownership": (3418, 3278, 6893, 5309, 1077, 6417, 31),
    "omit-traversal": (2735, 2693, 5309, 4548, 724, 5276, 4),
    "omit-either": (2723, 2687, 5308, 4548, 724, 5276, 4),
}
# Membership digests (sorted directed pairs, as in #2131). Counts alone cannot see a swapped pair.
PINNED_SET_SHA256 = {
    "group:matched/witnessed": "9aae6af10374b822b5a1922a13eb70429307b5059979418151b8cedc3376d4f2",
    "group:matched/unwitnessed": "82b81c22ca6d9f79cfd3f2336638c3850c3d93fc673084053e2ee462c7904b44",
    "group:unknown/witnessed": "fc068ad4b99153bcc68ce9a5883c8233133bc98f06b050cfc7c17d2b648afb19",
    "group:unknown/unwitnessed": "13d87567a3f87e6c1a21ec5bd1d294f73c59e72a82ca8e90f9719cb82061fd72",
    "group:outside-recovery/witnessed": "cf9d3b2bb562459c7025af05edc47cfbe0be3aff0bad4a01a9249b6f9e22c67a",
    "witness:omit-ownership": "d269118a74eb3c4fa6c7594ec7387be89d59dffd94f65a067334a855aa902a9e",
    "eligible:omit-ownership": "7aea6b64c0edcfd8634645a07bf01aeb0cf72abd9bc769baaca8cd4ef775e5ff",
    "excluded:omit-ownership": "9a4247d77d0d7270e2d3f6d324fae3718e3b76c10e8b49de71df87437dbc4993",
    "witness:omit-traversal": "0ea308cd551363b666fb7586f5c094000c3bba5579a9f07ac3fc68c854fdfe84",
    "eligible:omit-traversal": "9a9b4a5ae0df90b42125ce88857e8f73b41996aaf9dc6d9c5f6bf4ef0ae4665e",
    "excluded:omit-traversal": "8e7c135e614b5d1c16f7f05a06601fa25ee7593aeadfb9248aef5137b1f090da",
    "witness:omit-either": "0ea308cd551363b666fb7586f5c094000c3bba5579a9f07ac3fc68c854fdfe84",
    "eligible:omit-either": "dc5a41d339d97f07e5060faee667a05f2b3aab19604cbe57e7433e1cb1f29bac",
    "excluded:omit-either": "d66128d5c6e970adb6d387e871ead9d57b89563f157333fadd562510d1f50cca",
}


class OverlapError(ValueError):
    pass


@dataclass(frozen=True)
class Root:
    identifier: str
    rva: int | None
    ownership: tuple[str, ...]
    traversal: tuple[str, ...]


@dataclass(frozen=True)
class Site:
    root: str
    caller: int
    instruction: int
    disposition: str
    target: int | None


@dataclass(frozen=True)
class Inputs:
    reason_sets: tuple[tuple[str, ...], ...]
    matched: frozenset[Pair]
    unknown: dict[Pair, int]       # pair -> reason-set index
    excluded: dict[Pair, int]
    fabricated: frozenset[Pair]
    missing: frozenset[Pair]
    tails: frozenset[Pair]
    coverage_callers: tuple[int, ...]  # score callerCoverage order
    starts: frozenset[int]             # recovered function starts of the bound model
    roots: tuple[Root, ...]
    sites: tuple[Site, ...]


def check(condition: bool, message: str) -> None:
    if not condition:
        raise OverlapError(message)


def digest(pairs: Iterable[Pair]) -> str:
    return dev.digest_of_pairs(pairs)


def ratio(numerator: int, denominator: int) -> dict[str, int]:
    check(0 <= numerator <= denominator, f"numerator {numerator} exceeds its denominator {denominator}")
    return {"numerator": numerator, "denominator": denominator}


def caller_class(root: Root | None) -> str:
    if root is None:
        return "no-root"
    return {(False, False): "clean", (True, False): "ownership", (False, True): "traversal", (True, True): "both"}[
        (bool(root.ownership), bool(root.traversal))]


def masked(policy: tuple[str, ...], klass: str) -> bool:
    """Whether a caller class is omitted. Flags overlap, so the policy is a union, never a sum."""
    return (("ownership" in policy and klass in ("ownership", "both")) or
            ("traversal" in policy and klass in ("traversal", "both")))


# --- the analysis ---------------------------------------------------------------


def validate(inputs: Inputs) -> tuple[dict[str, Root], dict[int, Root]]:
    by_id: dict[str, Root] = {}
    by_rva: dict[int, Root] = {}
    for root in inputs.roots:
        check(root.identifier not in by_id, "duplicate root identifier")
        by_id[root.identifier] = root
        if root.rva is not None:
            check(root.rva not in by_rva, "two roots share one start coordinate")
            by_rva[root.rva] = root
    seen_instructions: set[int] = set()
    for site in inputs.sites:
        root = by_id.get(site.root)
        check(root is not None, "call site names an unknown root")
        check(root.rva is None or root.rva == site.caller, "recorded root and caller coordinate disagree")
        check(site.instruction not in seen_instructions, "two call sites share one instruction coordinate")
        seen_instructions.add(site.instruction)
        check(site.disposition != POSITIVE or site.target is not None, "positive site lacks a target")
    check(len(set(inputs.coverage_callers)) == len(inputs.coverage_callers), "duplicate caller coverage record")
    for caller in inputs.coverage_callers:
        check(caller in by_rva, "scoreable caller start has no recorded root at that coordinate")
    parts = {"matched": set(inputs.matched), "unknown": set(inputs.unknown), "fabricated": set(inputs.fabricated),
             "excluded": set(inputs.excluded)}
    total = sum(len(part) for part in parts.values())
    check(total == len(set().union(*parts.values())), "historical partitions overlap")
    check(not set(inputs.missing) & set().union(*parts.values()), "a missing known positive is also recovered")
    check(set(inputs.tails) <= set(inputs.matched) | set(inputs.missing), "tail mark outside the reference pairs")
    for index in list(inputs.unknown.values()) + list(inputs.excluded.values()):
        check(0 <= index < len(inputs.reason_sets), "reason-set index out of range")
    return by_id, by_rva


def analyze(inputs: Inputs) -> dict[str, Any]:
    by_id, by_rva = validate(inputs)
    historical = {name: set(getattr(inputs, name)) for name in ("matched", "fabricated", "missing")}
    historical["unknown"], historical["excluded"] = set(inputs.unknown), set(inputs.excluded)
    status_of: dict[Pair, str] = {}
    for name in ("matched", "unknown", "fabricated", "excluded", "missing"):
        for pair in historical[name]:
            status_of[pair] = "missing-known" if name == "missing" else name

    # Machine witnesses: a directed pair is witnessed by every positive site naming it.
    sites_of: dict[Pair, list[int]] = {}
    for site in inputs.sites:
        if site.disposition == POSITIVE:
            sites_of.setdefault((site.caller, site.target), []).append(site.instruction)
            check(by_rva.get(site.caller) is by_id[site.root], "positive site is not owned by the root at its caller start")
    for pair in sites_of:
        status_of.setdefault(pair, "outside-recovery")

    universe = sorted(status_of)
    rows = []
    for pair in universe:
        caller, callee = pair
        status = status_of[pair]
        witnessed = pair in sites_of
        reason = inputs.unknown.get(pair, inputs.excluded.get(pair))
        rows.append({
            "pair": pair, "status": status, "witnessed": witnessed, "sites": sorted(sites_of.get(pair, ())),
            "reasonSet": reason, "tail": pair in inputs.tails,
            "callerStart": caller in inputs.starts, "calleeStart": callee in inputs.starts,
            "callerClass": caller_class(by_rva.get(caller)),
        })
    row_of = {row["pair"]: row for row in rows}

    def group(row: dict[str, Any]) -> str:
        return f"{row['status']}/{'witnessed' if row['witnessed'] else 'unwitnessed'}"

    group_names = [f"{status}/{side}" for status in STATUSES for side in ("witnessed", "unwitnessed")
                   if not (status == "outside-recovery" and side == "unwitnessed")]

    def pairs_where(selected: Iterable[dict[str, Any]]) -> list[Pair]:
        return [row["pair"] for row in selected]

    def endpoint_starts(selected: Iterable[dict[str, Any]]) -> dict[str, int]:
        counter = Counter((row["callerStart"], row["calleeStart"]) for row in selected)
        return {f"caller{'+' if a else '-'}/callee{'+' if b else '-'}": counter[(a, b)]
                for a in (True, False) for b in (True, False)}

    def cell(selected: list[dict[str, Any]]) -> dict[str, Any]:
        sites = sum(len(row["sites"]) for row in selected)
        return {"pairs": len(selected), "sha256": digest(pairs_where(selected)), "witnessSites": sites,
                "repeatedWitnessPairs": sum(len(row["sites"]) > 1 for row in selected),
                "tailMarked": sum(row["tail"] for row in selected), "endpointStarts": endpoint_starts(selected),
                "callerClasses": {name: sum(row["callerClass"] == name for row in selected) for name in CLASSES}}

    groups = {name: cell([row for row in rows if group(row) == name]) for name in group_names}
    check(sum(entry["pairs"] for entry in groups.values()) == len(rows), "groups do not partition the pair universe")

    def count(status: tuple[str, ...], witnessed: bool | None = None) -> int:
        return sum(row["status"] in status and (witnessed is None or row["witnessed"] == witnessed) for row in rows)

    # Both directions, with empty categories kept.
    witnessed_by_status = {status: count((status,), True) for status in STATUSES}
    witness_total = sum(witnessed_by_status.values())
    crosstab = {
        "witnessDirection": {
            "denominator": {"name": "distinct machine witness pairs", "pairs": witness_total},
            "byHistoricalStatus": witnessed_by_status,
            "outsideEligibleRecovery": sum(witnessed_by_status[s] for s in STATUSES if s not in ELIGIBLE),
            "outsideKnownPositives": sum(witnessed_by_status[s] for s in STATUSES if s not in KNOWN),
        },
        "historicalDirection": {
            **{status: {"witnessed": count((status,), True), "unwitnessed": count((status,), False), "total": count((status,))}
               for status in STATUSES if status != "outside-recovery"},
            "outside-recovery": {"witnessed": witnessed_by_status["outside-recovery"], "unwitnessed": "outside this frame",
                                 "total": witnessed_by_status["outside-recovery"]}},
        "denominators": {
            "knownPositives": count(KNOWN), "unknownClaims": count(("unknown",)),
            "eligibleClaims": count(ELIGIBLE), "excludedPairs": count(("excluded",)),
            "witnessPairs": witness_total, "distinctPairUniverse": len(rows),
        },
    }
    check(crosstab["witnessDirection"]["outsideKnownPositives"] ==
          crosstab["witnessDirection"]["outsideEligibleRecovery"] + witnessed_by_status["unknown"] + witnessed_by_status["fabricated"],
          "the two witness-only sets disagree")
    witness_only = {
        "outsideEligibleRecovery": cell([r for r in rows if r["witnessed"] and r["status"] not in ELIGIBLE]),
        "outsideKnownPositives": cell([r for r in rows if r["witnessed"] and r["status"] not in KNOWN]),
        "note": ("the first set is contained in the second; the second also holds the witnessed unknown (and fabricated) claims. "
                 "A shared witness changes no reference label."),
    }

    # Root accounting joined by recorded root identifier, coordinates checked.
    site_counts = Counter(site.root for site in inputs.sites)
    coverage = set(inputs.coverage_callers)
    root_class = {root.identifier: caller_class(root) for root in inputs.roots}
    ownership_roots = {r.identifier for r in inputs.roots if r.ownership}
    traversal_roots = {r.identifier for r in inputs.roots if r.traversal}
    accounting = {
        "roots": len(inputs.roots), "rootsWithoutSites": sum(site_counts[r.identifier] == 0 for r in inputs.roots),
        "rootsWithoutRva": sum(r.rva is None for r in inputs.roots),
        "rootsWithRva": sum(r.rva is not None for r in inputs.roots),
        "eligibleCallerStarts": len(coverage),
        "rootsOutsideCallerScope": sum(r.rva is None or r.rva not in coverage for r in inputs.roots),
        "addressedRootsOutsideCallerScope": sum(r.rva is not None and r.rva not in coverage for r in inputs.roots),
        "rootsWithOwnershipProblems": len(ownership_roots), "rootsWithTraversalStops": len(traversal_roots),
        "rootsInBothFlagSets": len(ownership_roots & traversal_roots),
        "rootsInEitherFlagSet": len(ownership_roots | traversal_roots),
        "eligibleStartsWithOwnershipProblems": sum(r.rva in coverage for r in inputs.roots if r.identifier in ownership_roots),
        "eligibleStartsWithTraversalStops": sum(r.rva in coverage for r in inputs.roots if r.identifier in traversal_roots),
        "sites": len(inputs.sites), "sitesByRootCoordinateChecked": sum(
            by_id[s.root].rva == s.caller for s in inputs.sites),
        "joins": "sites join roots by recorded root identifier; the root's start coordinate must equal the site's caller coordinate",
    }
    excluded_rows = [r for r in rows if r["status"] == "excluded"]
    no_root_excluded = [r for r in excluded_rows if r["callerClass"] == "no-root"]
    accounting["excludedPairs"] = len(excluded_rows)
    accounting["excludedPairsWithoutRoot"] = len(no_root_excluded)
    accounting["excludedCallersWithoutRoot"] = len({r["pair"][0] for r in no_root_excluded})
    accounting["excludedPairsWithoutRootNote"] = "kept in every view: a caller with no recorded root carries no recorded flag"
    accounting["excludedPairsInRootJoin"] = len(excluded_rows) - len(no_root_excluded)

    policies = {}
    for name, policy in POLICIES:
        retained_roots = [r for r in inputs.roots if not masked(policy, root_class[r.identifier])]
        removed_roots = [r for r in inputs.roots if masked(policy, root_class[r.identifier])]
        kept_sites = Counter()
        dropped_sites = Counter()
        for site in inputs.sites:
            (dropped_sites if masked(policy, root_class[site.root]) else kept_sites)[site.disposition] += 1
        retained = [r for r in rows if not masked(policy, r["callerClass"])]
        removed = [r for r in rows if masked(policy, r["callerClass"])]
        retained_pairs = {r["pair"] for r in retained}
        callee_masked = [r for r in retained if masked(policy, caller_class(by_rva.get(r["pair"][1])))]

        def by_status(selected: list[dict[str, Any]], witnessed: bool | None = None) -> dict[str, int]:
            return {s: sum(r["status"] == s and (witnessed is None or r["witnessed"] == witnessed) for r in selected) for s in STATUSES}

        retained_witness = [r for r in retained if r["witnessed"]]
        removed_witness = [r for r in removed if r["witnessed"]]
        fixed = {"knownPositives": crosstab["denominators"]["knownPositives"],
                 "unknownClaims": crosstab["denominators"]["unknownClaims"],
                 "eligibleClaims": crosstab["denominators"]["eligibleClaims"],
                 "excludedPairs": crosstab["denominators"]["excludedPairs"]}
        restricted = {"knownPositives": sum(r["status"] in KNOWN for r in retained),
                      "unknownClaims": sum(r["status"] == "unknown" for r in retained),
                      "eligibleClaims": sum(r["status"] in ELIGIBLE for r in retained),
                      "excludedPairs": sum(r["status"] == "excluded" for r in retained)}
        known_witnessed = sum(r["status"] in KNOWN for r in retained_witness)
        unknown_witnessed = sum(r["status"] == "unknown" for r in retained_witness)
        policies[name] = {
            "omits": list(policy),
            "roots": {
                "total": len(inputs.roots), "retained": len(retained_roots), "removed": len(removed_roots),
                "removedByClass": {k: sum(root_class[r.identifier] == k for r in removed_roots) for k in CLASSES},
                "retainedWithoutSites": sum(site_counts[r.identifier] == 0 for r in retained_roots),
                "retainedWithoutRva": sum(r.rva is None for r in retained_roots),
            },
            "callerStarts": {"eligible": len(coverage),
                             "retained": sum(r.rva in coverage for r in retained_roots),
                             "removed": sum(r.rva in coverage for r in removed_roots)},
            "sites": {"retainedByDisposition": dict(sorted(kept_sites.items())), "removedByDisposition": dict(sorted(dropped_sites.items())),
                      "retained": sum(kept_sites.values()), "removed": sum(dropped_sites.values())},
            "distinctPairs": {"universe": len(rows), "retained": len(retained), "removed": len(removed),
                              "retainedByStatus": by_status(retained), "removedByStatus": by_status(removed),
                              "retainedWithoutRootCaller": sum(r["callerClass"] == "no-root" for r in retained),
                              "retainedWithMaskedCalleeRoot": len(callee_masked),
                              "calleeRule": "membership is tested on the first endpoint only; a masked callee does not remove a retained caller's pair"},
            "excludedPairs": {"original": len(excluded_rows), "retained": restricted["excludedPairs"],
                              "removed": len(excluded_rows) - restricted["excludedPairs"],
                              "retainedWithoutRootCaller": sum(r["status"] == "excluded" and r["callerClass"] == "no-root" for r in retained)},
            "witnessPairs": {"total": witness_total, "retained": len(retained_witness), "removed": len(removed_witness),
                             "retainedByStatus": by_status(retained_witness), "removedByStatus": by_status(removed_witness),
                             "retainedOutsideEligibleRecovery": sum(r["status"] not in ELIGIBLE for r in retained_witness),
                             "retainedOutsideKnownPositives": sum(r["status"] not in KNOWN for r in retained_witness)},
            "unwitnessed": {"knownRetained": sum(r["status"] in KNOWN and not r["witnessed"] for r in retained),
                            "knownRemoved": sum(r["status"] in KNOWN and not r["witnessed"] for r in removed),
                            "unknownRetained": sum(r["status"] == "unknown" and not r["witnessed"] for r in retained),
                            "unknownRemoved": sum(r["status"] == "unknown" and not r["witnessed"] for r in removed)},
            "machineOnly": {
                "frame": "fixed-historical",
                "note": "caller restriction applied to machine witnesses alone; historical claims stay fixed",
                "denominators": fixed,
                "knownWitnessed": ratio(known_witnessed, fixed["knownPositives"]),
                "unknownWitnessed": ratio(unknown_witnessed, fixed["unknownClaims"]),
                "witnessesOutsideEligibleRecovery": sum(r["status"] not in ELIGIBLE for r in retained_witness),
                "witnessSha256": digest(pairs_where(retained_witness)),
            },
            "symmetric": {
                "frame": "matched-caller-restriction",
                "note": "the same retained caller set applied to the historical claims and the machine witnesses",
                "denominators": restricted,
                "knownWitnessed": ratio(known_witnessed, restricted["knownPositives"]),
                "unknownWitnessed": ratio(unknown_witnessed, restricted["unknownClaims"]),
                "witnessesOutsideEligibleRecovery": sum(r["status"] not in ELIGIBLE for r in retained_witness),
                "witnessSha256": digest(pairs_where(retained_witness)),
                "claimSha256": {"eligible": digest(r["pair"] for r in retained if r["status"] in ELIGIBLE),
                                "excluded": digest(r["pair"] for r in retained if r["status"] == "excluded")},
            },
        }
        check(len(retained_pairs) == len(retained), "retained pair list repeats a pair")
        check(len(retained) + len(removed) == len(rows), "policy does not partition the pair universe")
        check(len(retained_roots) + len(removed_roots) == len(inputs.roots), "policy does not partition the roots")
    check_frames(policies, crosstab["denominators"])

    coverage_index = {caller: index for index, caller in enumerate(inputs.coverage_callers)}
    pairs_table = [[hex(r["pair"][0]), hex(r["pair"][1]), STATUSES.index(r["status"]), r["reasonSet"], int(r["tail"]),
                    [hex(s) for s in r["sites"]], int(r["callerStart"]), int(r["calleeStart"]), CLASSES.index(r["callerClass"]),
                    coverage_index.get(r["pair"][0])] for r in rows]
    root_table = [[r.identifier, None if r.rva is None else hex(r.rva), site_counts[r.identifier], sorted(r.ownership), sorted(r.traversal),
                   CLASSES.index(root_class[r.identifier]), int(r.rva in coverage)] for r in sorted(inputs.roots, key=lambda r: r.identifier)]
    unresolved = [[s.root, hex(s.instruction), s.disposition, None if s.target is None else hex(s.target)]
                  for s in sorted(inputs.sites, key=lambda s: s.instruction) if s.disposition != POSITIVE]
    return {
        "crossTabs": crosstab, "groups": groups, "witnessOnly": witness_only, "rootAccounting": accounting,
        "policies": policies, "statuses": list(STATUSES), "callerClasses": list(CLASSES),
        "reasonSets": [list(item) for item in inputs.reason_sets],
        "pairColumns": ["callerRva", "calleeRva", "status", "reasonSet", "tailMarked", "witnessSiteRvas", "callerStartRecovered",
                        "calleeStartRecovered", "callerClass", "callerCoverageIndex"],
        "pairs": pairs_table,
        "rootColumns": ["id", "rva", "sites", "ownershipProblems", "traversalStops", "class", "eligibleCallerStart"],
        "roots": root_table,
        "unresolvedColumns": ["rootId", "instructionRva", "disposition", "targetRva"],
        "unresolvedSites": unresolved,
        "memberships": {"universeSha256": digest(universe)},
    }


def check_frames(policies: dict[str, Any], fixed: dict[str, int]) -> None:
    """The two denominators never mix: machine-only keeps the fixed totals, symmetric the retained ones."""
    for name, policy in policies.items():
        machine, symmetric = policy["machineOnly"], policy["symmetric"]
        check(machine["frame"] == "fixed-historical" and symmetric["frame"] == "matched-caller-restriction", f"{name}: frame labels")
        for key, value in (("knownPositives", fixed["knownPositives"]), ("unknownClaims", fixed["unknownClaims"]),
                           ("eligibleClaims", fixed["eligibleClaims"]), ("excludedPairs", fixed["excludedPairs"])):
            check(machine["denominators"][key] == value, f"{name}: machine-only denominator {key} left the fixed historical total")
        check(machine["knownWitnessed"]["denominator"] == fixed["knownPositives"], f"{name}: machine-only known ratio")
        check(machine["unknownWitnessed"]["denominator"] == fixed["unknownClaims"], f"{name}: machine-only unknown ratio")
        check(symmetric["knownWitnessed"]["denominator"] == symmetric["denominators"]["knownPositives"], f"{name}: symmetric known ratio")
        check(symmetric["unknownWitnessed"]["denominator"] == symmetric["denominators"]["unknownClaims"], f"{name}: symmetric unknown ratio")
        check(machine["knownWitnessed"]["numerator"] == symmetric["knownWitnessed"]["numerator"], f"{name}: numerators must agree")
        check(machine["unknownWitnessed"]["numerator"] == symmetric["unknownWitnessed"]["numerator"], f"{name}: unknown numerators must agree")
        check(symmetric["denominators"]["eligibleClaims"] == policy["distinctPairs"]["retainedByStatus"]["matched"] +
              policy["distinctPairs"]["retainedByStatus"]["unknown"] + policy["distinctPairs"]["retainedByStatus"]["fabricated"],
              f"{name}: symmetric eligible claims")


# --- binding to the retained evidence --------------------------------------------


def hexint(value: str) -> int:
    return int(value, 16)


def real_inputs(measurement: dict[str, Any], report: dict[str, Any], starts: frozenset[int]) -> Inputs:
    """Plain records from the verified measurement, machine report and bound model."""
    historical = measurement["historical"]
    reasons = tuple(tuple(item) for item in historical["reasonSets"])
    pair = lambda row: (hexint(row[0]), hexint(row[1]))  # noqa: E731
    roots = tuple(Root(r["id"], None if r["rva"] is None else hexint(r["rva"]), tuple(sorted(r["ownershipProblems"])),
                       tuple(sorted(r["traversalStops"]))) for r in report["roots"])
    sites = tuple(Site(c["callerRoot"], hexint(c["callerRva"]), hexint(c["instructionRva"]), c["disposition"],
                       None if c["directTargetRva"] is None else hexint(c["directTargetRva"])) for c in report["calls"])
    return Inputs(
        reason_sets=reasons,
        matched=frozenset(pair(row) for row in historical["matchedPairs"]),
        unknown={pair(row): row[2] for row in historical["unknownPairs"]},
        excluded={pair(row): row[2] for row in historical["excludedPairs"]},
        fabricated=frozenset(), missing=frozenset(),
        tails=frozenset(pair(row) for row in historical["tailMarkedReferencePairs"]),
        coverage_callers=tuple(hexint(row["callerRva"]) for row in historical["scoreableCallerCoverage"]["rows"]),
        starts=starts, roots=roots, sites=sites)


def load_retained(measurement: dict[str, Any]) -> tuple[dict[str, Any], frozenset[int], dict[str, Any]]:
    """The machine report and the bound model's recovered starts, each tied back to the verified measurement."""
    paths = dev.input_paths()
    inventory = {row["role"]: row for row in dev.inventory_module().load_inventory()["files"]}
    ledger = dev.Ledger()
    try:
        report_bytes, _ = dev.verify_component(paths["machine-call-evidence"], ledger)
        check(hashlib.sha256(report_bytes).hexdigest() == inventory["machine-call-report"]["decoded"]["sha256"],
              "decoded machine report differs from its pinned identity")
        model_bytes = dev.read_pinned(paths["historical-score-model"], inventory["historical-score-model"], "historical-score-model")
        bound = load_bound_stripped_model(paths["artifact-manifest"].parent, paths["historical-score-model"],
                                          paths["historical-score-binding"], paths["historical-score-qualification"])
    except (dev.MeasurementError, CoverageError) as error:
        raise OverlapError(f"retained input rejected: {error}") from None
    check(hashlib.sha256(model_bytes).hexdigest() == dev.HISTORICAL_MODEL_SHA256 == bound.model_record["sha256"],
          "bound model is not the pinned historical model")
    report = json.loads(report_bytes)
    rvas = {function.identifier: function.rva for function in bound.model.functions}
    entries, _ = dev.model_pairs(model_bytes, rvas, bound.model.image_base)
    starts = frozenset(function.rva for function in bound.model.functions)
    historical = measurement["historical"]
    pairs = lambda key: {(hexint(row[0]), hexint(row[1])) for row in historical[key]}  # noqa: E731
    partition = pairs("matchedPairs") | pairs("unknownPairs") | pairs("excludedPairs")
    check(set(entries) == partition and digest(entries) == dev.HISTORICAL_SET_SHA256["recovered"],
          "the bound model's recovered pairs differ from the verified historical partition")
    machine = measurement["machine"]
    witnesses: dict[Pair, list[int]] = {}
    for call in report["calls"]:
        if call["disposition"] == POSITIVE:
            witnesses.setdefault((hexint(call["callerRva"]), hexint(call["directTargetRva"])), []).append(hexint(call["instructionRva"]))
    check({p: sorted(s) for p, s in witnesses.items()} ==
          {(hexint(a), hexint(b)): sorted(hexint(x) for x in sites) for a, b, sites in machine["pairs"]} and
          digest(witnesses) == dev.MACHINE_PAIR_SET_SHA256, "machine report sites differ from the verified measurement")
    check({r["id"]: (r["rva"], sorted(r["ownershipProblems"]), sorted(r["traversalStops"])) for r in report["roots"]} ==
          {r[0]: (r[1], r[3], r[4]) for r in machine["roots"]} and len(report["roots"]) == len(machine["roots"]),
          "machine report roots differ from the verified measurement")
    return report, starts, {"modelFunctions": len(bound.model.functions), "modelSha256": dev.HISTORICAL_MODEL_SHA256}


def verify_expected(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Reconcile the real case with the totals recorded in the issue; any difference stops the run."""
    rows: list[dict[str, Any]] = []

    def expect(name: str, observed: Any, expected: Any) -> None:
        if observed != expected:
            raise OverlapError(f"{name}: observed {observed!r}, expected {expected!r}")
        rows.append({"id": name, "value": expected})

    cross, accounting, groups = result["crossTabs"], result["rootAccounting"], result["groups"]
    witness = cross["witnessDirection"]
    expect("witness-pairs", witness["denominator"]["pairs"], EXPECTED["witnessPairs"])
    expect("witness-matched", witness["byHistoricalStatus"]["matched"], EXPECTED["witnessMatched"])
    expect("witness-unknown", witness["byHistoricalStatus"]["unknown"], EXPECTED["witnessUnknown"])
    expect("witness-outside-eligible-recovery", witness["outsideEligibleRecovery"], EXPECTED["witnessOutsideRecovery"])
    expect("witness-outside-known-positives", witness["outsideKnownPositives"], EXPECTED["witnessOutsideKnown"])
    expect("known-positives", cross["denominators"]["knownPositives"], EXPECTED["knownPositives"])
    expect("unknown-claims", cross["denominators"]["unknownClaims"], EXPECTED["unknownClaims"])
    expect("eligible-claims", cross["denominators"]["eligibleClaims"], EXPECTED["eligibleClaims"])
    expect("excluded-pairs", cross["denominators"]["excludedPairs"], EXPECTED["excludedPairs"])
    expect("known-unwitnessed", groups["matched/unwitnessed"]["pairs"], EXPECTED["knownWithoutWitness"])
    expect("unknown-unwitnessed", groups["unknown/unwitnessed"]["pairs"], EXPECTED["unknownWithoutWitness"])
    expect("witness-outside-recovery-endpoint-starts", groups["outside-recovery/witnessed"]["endpointStarts"],
           {"caller+/callee+": 31, "caller+/callee-": 0, "caller-/callee+": 0, "caller-/callee-": 0})
    for key in ("roots", "rootsWithoutSites", "rootsWithoutRva", "eligibleCallerStarts", "rootsOutsideCallerScope",
                "rootsWithOwnershipProblems", "rootsWithTraversalStops", "excludedPairsWithoutRoot", "excludedCallersWithoutRoot"):
        expect(f"accounting-{key}", accounting[key], EXPECTED[key])
    expect("accounting-excluded-pairs", accounting["excludedPairs"], EXPECTED["excludedPairs"])
    expect("accounting-flags-overlap", accounting["rootsInBothFlagSets"], 0)
    for name, (roots, callers, claims, known, unknown, witnesses, outside) in EXPECTED_POLICY.items():
        policy = result["policies"][name]
        got = (policy["roots"]["retained"], policy["callerStarts"]["retained"], policy["symmetric"]["denominators"]["eligibleClaims"],
               policy["machineOnly"]["knownWitnessed"]["numerator"], policy["machineOnly"]["unknownWitnessed"]["numerator"],
               policy["witnessPairs"]["retained"], policy["witnessPairs"]["retainedOutsideEligibleRecovery"])
        expect(f"policy-{name}", got, (roots, callers, claims, known, unknown, witnesses, outside))
        expect(f"policy-{name}-fixed-claims", policy["machineOnly"]["denominators"]["eligibleClaims"], EXPECTED["eligibleClaims"])
    either = result["policies"]["omit-either"]
    expect("combined-witnesses", (either["witnessPairs"]["retained"], either["machineOnly"]["knownWitnessed"]["numerator"],
                                  either["machineOnly"]["unknownWitnessed"]["numerator"], either["witnessPairs"]["retainedOutsideEligibleRecovery"]),
           (5276, 4548, 724, 4))
    expect("combined-matched-claims", (either["symmetric"]["denominators"]["eligibleClaims"], either["symmetric"]["denominators"]["knownPositives"],
                                       either["symmetric"]["denominators"]["unknownClaims"]), (5308, 4548, 760))
    expect("combined-unwitnessed-known", (either["unwitnessed"]["knownRetained"], either["unwitnessed"]["knownRemoved"]), (0, 227))
    expect("unwitnessed-known-callers", {k: v for k, v in groups["matched/unwitnessed"]["callerClasses"].items() if v}, {"traversal": 227})
    expect("combined-excluded", (either["excludedPairs"]["retainedWithoutRootCaller"], either["excludedPairs"]["original"]), (6, 2011))
    for name, expected in PINNED_SET_SHA256.items():
        expect(f"pinned-set-{name}", pinned_set(result, name), expected)
    return rows


def pinned_set(result: dict[str, Any], name: str) -> str:
    kind, _, key = name.partition(":")
    if kind == "group":
        return result["groups"][key]["sha256"]
    policy = result["policies"][key]
    if kind == "witness":
        return policy["machineOnly"]["witnessSha256"]
    return policy["symmetric"]["claimSha256"][kind]


def explanation(either: dict[str, Any]) -> list[str]:
    removed, fixed = either["unwitnessed"]["knownRemoved"], either["machineOnly"]["knownWitnessed"]
    return [
        f"Omitting roots with traversal stops removes all {removed} known positives that have no machine witness (their callers are roots "
        "whose traversal stopped). The matched-restriction ratio then holds only witnessed known positives.",
        "That ratio reflects which callers were retained, not what the machine evidence found: the removed callers' missing witnesses are "
        "unobserved rather than absent, and the machine evidence never claims negative completeness. It cannot prove completeness.",
        f"With the historical sets held fixed the same witnesses cover {fixed['numerator']} of {fixed['denominator']} known positives.",
        "Endpoint overlap cannot establish site identity, runtime behavior, accuracy or completeness.",
    ]


def retained_inputs() -> tuple[dict[str, Any], Inputs, dict[str, Any]]:
    """The verified #2131 measurement, the plain records derived from it and the bound model identity."""
    measurement = dev.measure()
    report, starts, model = load_retained(measurement)
    return measurement, real_inputs(measurement, report, starts), model


def measure_overlap(retained: tuple[dict[str, Any], Inputs, dict[str, Any]] | None = None) -> dict[str, Any]:
    measurement, inputs, model = retained or retained_inputs()
    core = dev.canonical_text({key: value for key, value in measurement.items() if key != "objectAvailability"})
    result = analyze(inputs)
    checks = verify_expected(result)
    return {
        "schemaVersion": 1, "reportId": REPORT_ID,
        "authority": {"scope": "development-observation-only", "offline": True, "newCapture": False, "heldOutAccess": False,
                      "newLabels": False, "referenceLabelsChanged": False, "releaseEligible": False, "productionAccepted": False,
                      "redistribution": "unresolved", "notCpeV1": measurement["historical"]["semantics"]["notCpeV1"]},
        "source": {"developmentReportId": measurement["reportId"], "developmentMeasurementSha256": hashlib.sha256(core).hexdigest(),
                   "inventorySha256": measurement["inventory"]["sha256"], "inputs": measurement["inputs"]["files"],
                   "historicalModel": model, "sharedDecoder": measurement["provenance"]["sharedDecoder"],
                   "historicalSiteInformation": measurement["historical"]["siteInformation"],
                   "historicalDuplicates": measurement["historical"]["duplicates"]},
        "overlap": result,
        "explanation": explanation(result["policies"]["omit-either"]),
        "checks": checks,
        "objectAvailability": measurement["objectAvailability"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new JSON file under build/")
    arguments = parser.parse_args(argv)
    try:
        report = measure_overlap()
        payload = dev.canonical_text(report)
        core = dev.canonical_text({key: value for key, value in report.items() if key != "objectAvailability"})
        dev.write_output(arguments.output, payload)
    except (OverlapError, dev.MeasurementError) as error:
        print(f"overlap rejected: {error}", file=sys.stderr)
        return 1
    result = report["overlap"]
    witness = result["crossTabs"]["witnessDirection"]
    print(f"witness pairs {witness['denominator']['pairs']}: " + ", ".join(f"{k} {v}" for k, v in witness["byHistoricalStatus"].items()))
    for name, policy in result["policies"].items():
        print(f"{name}: roots {policy['roots']['retained']}, callers {policy['callerStarts']['retained']}, witness pairs "
              f"{policy['witnessPairs']['retained']}, fixed known {policy['machineOnly']['knownWitnessed']['numerator']}/"
              f"{policy['machineOnly']['knownWitnessed']['denominator']}, matched known {policy['symmetric']['knownWitnessed']['numerator']}/"
              f"{policy['symmetric']['knownWitnessed']['denominator']}")
    print("Development observation only; no release, production or redistribution authority.")
    print(f"output sha256 {hashlib.sha256(payload).hexdigest()} ({len(payload)} bytes) -> {arguments.output}")
    print(f"measurementSha256 {hashlib.sha256(core).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
