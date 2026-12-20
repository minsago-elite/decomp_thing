"""Controls for the historical call-pair overlap analysis (#2134).

Synthetic cases exercise the analysis core on its own. The real retained case
reads only development evidence already in the repository and needs the same
machine producer commit as the #2131 tests. The replay checks optional study
and external history when available locally. Nothing is fetched or captured.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / "build/call-pair-overlap-tests"

from oracle.gcc import call_pair_development as dev  # noqa: E402
from oracle.gcc import call_pair_overlap as overlap  # noqa: E402
from oracle.gcc.call_pair_overlap import Inputs, OverlapError, Root, Site  # noqa: E402

COMMAND = [sys.executable, "-B", str(ROOT / "oracle/gcc/call_pair_overlap.py")]
POS = overlap.POSITIVE


def toy(**changes) -> Inputs:
    """A small world exercising every distinction at once.

    Roots: A clean (two sites to B, one unresolved), B traversal stop, C both flags, D clean without sites,
    E ownership problem, U unaddressed with an ownership problem. Caller 0x900 has no root.
    """
    roots = (
        Root("rA", 0x100, (), ()), Root("rB", 0x200, (), ("stop",)), Root("rC", 0x300, ("own",), ("stop",)),
        Root("rD", 0x400, (), ()), Root("rE", 0x500, ("own",), ()), Root("rU", None, ("own",), ()),
    )
    sites = (
        Site("rA", 0x100, 0x110, POS, 0x200), Site("rA", 0x100, 0x120, POS, 0x200),   # one pair witnessed twice
        Site("rA", 0x100, 0x130, "unresolved-indirect-target", None),
        Site("rB", 0x200, 0x210, POS, 0x300),
        Site("rE", 0x500, 0x510, POS, 0x100),                                          # witnessed, no historical record
        Site("rC", 0x300, 0x310, POS, 0x400),
    )
    base = Inputs(
        reason_sets=(("callee-oracle-excluded",), ("callee-outside-oracle",)),
        matched=frozenset({(0x100, 0x200), (0x200, 0x300), (0x400, 0x100)}),
        unknown={(0x300, 0x100): 0, (0x300, 0x400): 1}, excluded={(0x900, 0x100): 0, (0x400, 0x500): 1, (0x900, 0x200): 0},
        fabricated=frozenset(), missing=frozenset(), tails=frozenset({(0x100, 0x200)}),
        coverage_callers=(0x100, 0x200, 0x300, 0x400, 0x500), starts=frozenset({0x100, 0x200, 0x300, 0x400, 0x500}),
        roots=roots, sites=sites)
    return dataclasses.replace(base, **changes)


class SyntheticControls(unittest.TestCase):
    def setUp(self) -> None:
        self.inputs = toy()
        self.result = overlap.analyze(self.inputs)
        self.policies = self.result["policies"]

    def test_duplicate_witnesses_collapse_to_one_pair_and_keep_every_site(self) -> None:
        row = next(row for row in self.result["pairs"] if row[:2] == ["0x100", "0x200"])
        self.assertEqual(row[5], ["0x110", "0x120"])
        self.assertEqual(self.result["crossTabs"]["witnessDirection"]["denominator"]["pairs"], 4)
        group = self.result["groups"]["matched/witnessed"]
        self.assertEqual((group["pairs"], group["witnessSites"], group["repeatedWitnessPairs"], group["tailMarked"]), (2, 3, 1, 1))
        self.assertEqual(self.result["rootAccounting"]["sites"], 6)

    def test_both_directions_keep_empty_categories_and_the_two_witness_only_sets_apart(self) -> None:
        cross = self.result["crossTabs"]
        self.assertEqual(cross["witnessDirection"]["byHistoricalStatus"],
                         {"matched": 2, "unknown": 1, "fabricated": 0, "excluded": 0, "missing-known": 0, "outside-recovery": 1})
        self.assertEqual(cross["historicalDirection"]["matched"], {"witnessed": 2, "unwitnessed": 1, "total": 3})
        self.assertEqual(cross["historicalDirection"]["fabricated"], {"witnessed": 0, "unwitnessed": 0, "total": 0})
        self.assertEqual(cross["historicalDirection"]["excluded"], {"witnessed": 0, "unwitnessed": 3, "total": 3})
        self.assertEqual((cross["witnessDirection"]["outsideEligibleRecovery"], cross["witnessDirection"]["outsideKnownPositives"]), (1, 2))
        only = self.result["witnessOnly"]
        self.assertEqual((only["outsideEligibleRecovery"]["pairs"], only["outsideKnownPositives"]["pairs"]), (1, 2))
        self.assertEqual(sum(group["pairs"] for group in self.result["groups"].values()), 9)

    def test_overlapping_flags_use_a_union_never_a_sum(self) -> None:
        accounting = self.result["rootAccounting"]
        self.assertEqual((accounting["rootsWithOwnershipProblems"], accounting["rootsWithTraversalStops"],
                          accounting["rootsInBothFlagSets"], accounting["rootsInEitherFlagSet"]), (3, 2, 1, 4))
        either = self.policies["omit-either"]["roots"]
        self.assertEqual((either["total"], either["retained"], either["removed"]), (6, 2, 4))
        self.assertEqual(either["removedByClass"]["both"], 1)
        self.assertEqual(self.policies["omit-ownership"]["roots"]["retained"], 3)
        self.assertEqual(self.policies["omit-traversal"]["roots"]["retained"], 4)

    def test_no_site_and_unaddressed_roots_are_counted_but_never_callers(self) -> None:
        accounting = self.result["rootAccounting"]
        self.assertEqual((accounting["rootsWithoutSites"], accounting["rootsWithoutRva"], accounting["rootsWithRva"]), (2, 1, 5))
        self.assertEqual((accounting["eligibleCallerStarts"], accounting["rootsOutsideCallerScope"]), (5, 1))
        starts = self.policies["omit-ownership"]["callerStarts"]
        self.assertEqual((starts["eligible"], starts["retained"], starts["removed"]), (5, 3, 2))
        unaddressed = next(row for row in self.result["roots"] if row[0] == "rU")
        self.assertEqual((unaddressed[1], unaddressed[2], unaddressed[6]), (None, 0, 0))
        self.assertEqual(self.policies["omit-ownership"]["roots"]["retainedWithoutRva"], 0)
        self.assertEqual(self.policies["omit-traversal"]["roots"]["retainedWithoutRva"], 1)

    def test_caller_filtering_uses_the_first_endpoint_only(self) -> None:
        # Pair (0x100, 0x200): caller A is clean but the callee's root B has a traversal stop, so the pair stays.
        # Pairs from callers B and C go, whatever their callees are. A caller with no root is never masked.
        policy = self.policies["omit-traversal"]
        self.assertEqual(policy["distinctPairs"]["retainedWithMaskedCalleeRoot"], 2)   # (A,B) and the rootless caller's (0x900, B)
        self.assertEqual(policy["distinctPairs"]["retained"], 6)
        self.assertEqual(policy["witnessPairs"]["retainedByStatus"], {
            "matched": 1, "unknown": 0, "fabricated": 0, "excluded": 0, "missing-known": 0, "outside-recovery": 1})
        self.assertEqual((policy["witnessPairs"]["removedByStatus"]["matched"], policy["witnessPairs"]["removedByStatus"]["unknown"]), (1, 1))
        retained_pair = next(row for row in self.result["pairs"] if row[:2] == ["0x100", "0x200"])
        self.assertEqual(self.result["callerClasses"][retained_pair[8]], "clean")

    def test_excluded_callers_without_a_root_stay_visible_in_every_view(self) -> None:
        accounting = self.result["rootAccounting"]
        self.assertEqual((accounting["excludedPairs"], accounting["excludedPairsWithoutRoot"], accounting["excludedCallersWithoutRoot"],
                          accounting["excludedPairsInRootJoin"]), (3, 2, 1, 1))
        for name, policy in self.policies.items():
            self.assertEqual(policy["excludedPairs"]["retainedWithoutRootCaller"], 2, name)
            self.assertEqual(policy["excludedPairs"]["original"], 3, name)
            self.assertEqual(policy["excludedPairs"]["retained"] + policy["excludedPairs"]["removed"], 3, name)
        # A mask cannot hide a pair whose caller has no recorded root.
        self.assertEqual(self.policies["omit-either"]["excludedPairs"]["retained"], 3)

    def test_each_view_partitions_roots_sites_and_pairs(self) -> None:
        for name, policy in self.policies.items():
            self.assertEqual(policy["roots"]["retained"] + policy["roots"]["removed"], 6, name)
            self.assertEqual(policy["sites"]["retained"] + policy["sites"]["removed"], 6, name)
            pairs = policy["distinctPairs"]
            self.assertEqual(pairs["retained"] + pairs["removed"], 9, name)
            for key in ("retainedByStatus", "removedByStatus"):
                self.assertEqual(sum(pairs[key].values()), pairs[key.replace("ByStatus", "")], name)
        sites = self.policies["omit-either"]["sites"]
        self.assertEqual(sites["retainedByDisposition"], {POS: 2, "unresolved-indirect-target": 1})
        self.assertEqual(sites["removedByDisposition"], {POS: 3})

    def test_the_two_denominators_never_mix(self) -> None:
        either = self.policies["omit-either"]
        self.assertEqual(either["machineOnly"]["denominators"]["knownPositives"], 3)       # fixed historical
        self.assertEqual(either["symmetric"]["denominators"]["knownPositives"], 2)         # retained callers only
        self.assertEqual(either["machineOnly"]["knownWitnessed"], {"numerator": 1, "denominator": 3})
        self.assertEqual(either["symmetric"]["knownWitnessed"], {"numerator": 1, "denominator": 2})
        mixed = json.loads(json.dumps(self.policies))
        mixed["omit-either"]["symmetric"]["denominators"]["knownPositives"] = 3
        fixed = self.result["crossTabs"]["denominators"]
        with self.assertRaisesRegex(OverlapError, "symmetric known ratio"):
            overlap.check_frames(mixed, fixed)
        mixed = json.loads(json.dumps(self.policies))
        mixed["omit-either"]["machineOnly"]["denominators"]["eligibleClaims"] = 1
        with self.assertRaisesRegex(OverlapError, "left the fixed historical total"):
            overlap.check_frames(mixed, fixed)
        with self.assertRaises(OverlapError):
            overlap.ratio(4, 3)

    def test_changed_membership_at_fixed_counts_changes_the_digests(self) -> None:
        swapped = toy(matched=frozenset({(0x100, 0x200), (0x200, 0x300), (0x400, 0x300)}))
        other = overlap.analyze(swapped)
        self.assertEqual(other["crossTabs"]["denominators"]["knownPositives"], self.result["crossTabs"]["denominators"]["knownPositives"])
        self.assertNotEqual(other["groups"]["matched/unwitnessed"]["sha256"], self.result["groups"]["matched/unwitnessed"]["sha256"])
        # Moving a flag between two roots keeps every root count and changes which pairs survive.
        moved = toy(roots=tuple(dataclasses.replace(root, traversal=("stop",) if root.identifier == "rD" else ()) if root.identifier in ("rB", "rD") else root
                                for root in self.inputs.roots))
        again = overlap.analyze(moved)
        self.assertEqual(again["rootAccounting"]["rootsWithTraversalStops"], self.result["rootAccounting"]["rootsWithTraversalStops"])
        self.assertNotEqual(again["policies"]["omit-traversal"]["machineOnly"]["witnessSha256"],
                            self.result["policies"]["omit-traversal"]["machineOnly"]["witnessSha256"])

    def test_inconsistent_records_are_rejected(self) -> None:
        cases = {
            "unknown root": toy(sites=self.inputs.sites + (Site("rZ", 0x100, 0x140, POS, 0x200),)),
            "coordinate": toy(sites=self.inputs.sites + (Site("rA", 0x200, 0x140, POS, 0x200),)),
            "shared instruction": toy(sites=self.inputs.sites + (Site("rA", 0x100, 0x110, POS, 0x300),)),
            "duplicate root": toy(roots=self.inputs.roots + (self.inputs.roots[0],)),
            "overlapping partitions": toy(unknown={(0x100, 0x200): 0}),
            "stray tail": toy(tails=frozenset({(0x999, 0x999)})),
            "caller without root": toy(coverage_callers=(0x100, 0x777)),
        }
        for name, inputs in cases.items():
            with self.subTest(name), self.assertRaises(OverlapError):
                overlap.analyze(inputs)


class RealCase(unittest.TestCase):
    """The retained development case, verified by #2131 before this analysis reads it."""

    @classmethod
    def setUpClass(cls) -> None:
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.retained = overlap.retained_inputs()
        cls.inputs = cls.retained[1]
        cls.report = overlap.measure_overlap(cls.retained)
        cls.result = cls.report["overlap"]

    def test_the_issue_totals_reconcile_from_distinct_memberships(self) -> None:
        cross = self.result["crossTabs"]
        witness = cross["witnessDirection"]
        self.assertEqual(witness["denominator"]["pairs"], 6417)
        self.assertEqual({k: v for k, v in witness["byHistoricalStatus"].items()},
                         {"matched": 5309, "unknown": 1077, "fabricated": 0, "excluded": 0, "missing-known": 0, "outside-recovery": 31})
        self.assertEqual((witness["outsideEligibleRecovery"], witness["outsideKnownPositives"]), (31, 1108))
        history = cross["historicalDirection"]
        self.assertEqual(history["matched"], {"witnessed": 5309, "unwitnessed": 227, "total": 5536})
        self.assertEqual(history["unknown"], {"witnessed": 1077, "unwitnessed": 281, "total": 1358})
        self.assertEqual(history["excluded"], {"witnessed": 0, "unwitnessed": 2011, "total": 2011})
        self.assertEqual(history["outside-recovery"]["total"], 31)
        self.assertEqual(cross["denominators"], {"knownPositives": 5536, "unknownClaims": 1358, "eligibleClaims": 6894, "excludedPairs": 2011,
                                                 "witnessPairs": 6417, "distinctPairUniverse": 8936})
        self.assertEqual([row["id"] for row in self.report["checks"]][:3], ["witness-pairs", "witness-matched", "witness-unknown"])

    def test_groups_are_exact_disjoint_and_keep_endpoint_start_status(self) -> None:
        rows = self.result["pairs"]
        self.assertEqual(len(rows), 8936)
        self.assertEqual(len({(row[0], row[1]) for row in rows}), 8936)
        groups = self.result["groups"]
        self.assertEqual(sum(group["pairs"] for group in groups.values()), 8936)
        outside = groups["outside-recovery/witnessed"]
        self.assertEqual(outside["endpointStarts"], {"caller+/callee+": 31, "caller+/callee-": 0, "caller-/callee+": 0, "caller-/callee-": 0})
        self.assertEqual(groups["unknown/witnessed"]["endpointStarts"]["caller+/callee-"], 12)
        self.assertEqual(self.result["witnessOnly"]["outsideEligibleRecovery"]["pairs"], 31)
        self.assertEqual(self.result["witnessOnly"]["outsideKnownPositives"]["pairs"], 1108)
        # The 31 are inside the 1,108 and no label of a witnessed pair is changed.
        columns = self.result["pairColumns"]
        status = columns.index("status")
        labels = {name: sum(row[status] == index for row in rows) for index, name in enumerate(self.result["statuses"])}
        self.assertEqual((labels["matched"], labels["unknown"], labels["excluded"], labels["outside-recovery"]), (5536, 1358, 2011, 31))
        self.assertEqual(sum(row[columns.index("tailMarked")] for row in rows), 10)

    def test_four_caller_policies_reproduce_both_views(self) -> None:
        for name, (roots, callers, claims, known, unknown, witnesses, outside) in overlap.EXPECTED_POLICY.items():
            policy = self.result["policies"][name]
            self.assertEqual((policy["roots"]["retained"], policy["callerStarts"]["retained"], policy["symmetric"]["denominators"]["eligibleClaims"],
                              policy["machineOnly"]["knownWitnessed"]["numerator"], policy["machineOnly"]["unknownWitnessed"]["numerator"],
                              policy["witnessPairs"]["retained"], policy["witnessPairs"]["retainedOutsideEligibleRecovery"]),
                             (roots, callers, claims, known, unknown, witnesses, outside), name)
            self.assertEqual(policy["machineOnly"]["denominators"]["eligibleClaims"], 6894)
            self.assertEqual(policy["roots"]["retained"] + policy["roots"]["removed"], 3430)
            self.assertEqual(policy["sites"]["retained"] + policy["sites"]["removed"], 15376)
            self.assertEqual(policy["distinctPairs"]["retained"] + policy["distinctPairs"]["removed"], 8936)

    def test_combined_filter_and_the_unwitnessed_known_positives(self) -> None:
        either = self.result["policies"]["omit-either"]
        self.assertEqual(either["witnessPairs"]["retainedByStatus"]["matched"], 4548)
        self.assertEqual(either["witnessPairs"]["retainedByStatus"]["unknown"], 724)
        self.assertEqual(either["witnessPairs"]["retainedByStatus"]["outside-recovery"], 4)
        self.assertEqual(either["machineOnly"]["denominators"]["eligibleClaims"], 6894)
        self.assertEqual((either["symmetric"]["denominators"]["knownPositives"], either["symmetric"]["denominators"]["unknownClaims"]), (4548, 760))
        self.assertEqual(either["symmetric"]["knownWitnessed"], {"numerator": 4548, "denominator": 4548})
        self.assertEqual(either["machineOnly"]["knownWitnessed"], {"numerator": 4548, "denominator": 5536})
        self.assertEqual((either["unwitnessed"]["knownRetained"], either["unwitnessed"]["knownRemoved"]), (0, 227))
        self.assertTrue(any("cannot prove completeness" in line for line in self.report["explanation"]))

    def test_root_join_accounts_for_every_record(self) -> None:
        accounting = self.result["rootAccounting"]
        self.assertEqual((accounting["roots"], accounting["rootsWithoutSites"], accounting["rootsWithoutRva"], accounting["eligibleCallerStarts"]),
                         (3430, 891, 1, 3284))
        self.assertEqual((accounting["rootsOutsideCallerScope"], accounting["addressedRootsOutsideCallerScope"]), (146, 145))
        self.assertEqual((accounting["rootsWithOwnershipProblems"], accounting["rootsWithTraversalStops"], accounting["rootsInEitherFlagSet"]),
                         (12, 695, 707))
        self.assertEqual((accounting["excludedPairs"], accounting["excludedPairsWithoutRoot"], accounting["excludedCallersWithoutRoot"],
                          accounting["excludedPairsInRootJoin"]), (2011, 6, 2, 2005))
        self.assertEqual(accounting["sitesByRootCoordinateChecked"], 15376)
        # No mask can hide a pair whose caller has no root: all 2,011 remain visible without a mask, six in every view.
        for name, policy in self.result["policies"].items():
            self.assertEqual(policy["excludedPairs"]["retainedWithoutRootCaller"], 6, name)
        self.assertEqual(self.result["policies"]["all-roots"]["excludedPairs"]["retained"], 2011)

    def test_historical_detail_is_preserved(self) -> None:
        self.assertTrue(self.report["source"]["historicalSiteInformation"].startswith("unavailable"))
        self.assertTrue(self.report["source"]["historicalDuplicates"]["referenceSide"].startswith("unavailable"))
        self.assertTrue(self.result["unresolvedSites"])
        self.assertEqual(len(self.result["unresolvedSites"]), 4202)
        reasons = self.result["reasonSets"]
        columns = self.result["pairColumns"]
        for row in self.result["pairs"]:
            status = self.result["statuses"][row[columns.index("status")]]
            reason = row[columns.index("reasonSet")]
            self.assertEqual(reason is not None, status in ("unknown", "excluded"))
            if reason is not None:
                self.assertLess(reason, len(reasons))
        authority = self.report["authority"]
        for key in ("newCapture", "heldOutAccess", "newLabels", "referenceLabelsChanged", "releaseEligible", "productionAccepted"):
            self.assertIs(authority[key], False, key)
        self.assertIn("not independent evidence", self.report["source"]["sharedDecoder"]["limitation"])

    def test_membership_swapped_at_fixed_counts_is_rejected(self) -> None:
        matched = sorted(pair for pair in self.inputs.matched if pair not in self.inputs.tails)
        unknown = sorted(self.inputs.unknown)
        witnessed = {(call.caller, call.target) for call in self.inputs.sites if call.disposition == overlap.POSITIVE}
        first = next(pair for pair in matched if pair in witnessed)
        second = next(pair for pair in unknown if pair in witnessed)
        swapped = dataclasses.replace(
            self.inputs, matched=(self.inputs.matched - {first}) | {second},
            unknown={**{pair: index for pair, index in self.inputs.unknown.items() if pair != second}, first: self.inputs.unknown[second]})
        result = overlap.analyze(swapped)
        self.assertEqual((result["groups"]["matched/witnessed"]["pairs"], result["groups"]["unknown/witnessed"]["pairs"]), (5309, 1077))
        self.assertEqual(result["crossTabs"]["denominators"], self.result["crossTabs"]["denominators"])
        self.assertNotEqual(overlap.pinned_set(result, "group:matched/witnessed"), overlap.PINNED_SET_SHA256["group:matched/witnessed"])
        with self.assertRaises(OverlapError):
            overlap.verify_expected(result)

    def test_a_root_flag_moved_at_fixed_counts_is_rejected(self) -> None:
        stopped = next(root for root in self.inputs.roots if root.traversal and any(call.root == root.identifier for call in self.inputs.sites))
        clean = next(root for root in self.inputs.roots if not root.ownership and not root.traversal and root.rva is not None and
                     any(call.root == root.identifier for call in self.inputs.sites))
        roots = tuple(dataclasses.replace(root, traversal=stopped.traversal if root is clean else ()) if root in (stopped, clean) else root
                      for root in self.inputs.roots)
        result = overlap.analyze(dataclasses.replace(self.inputs, roots=roots))
        self.assertEqual(result["rootAccounting"]["rootsWithTraversalStops"], 695)
        with self.assertRaises(OverlapError):
            overlap.verify_expected(result)

    def test_a_swapped_denominator_is_rejected(self) -> None:
        mixed = json.loads(json.dumps(self.result))
        mixed["policies"]["omit-either"]["machineOnly"]["denominators"]["knownPositives"] = 4548
        with self.assertRaisesRegex(OverlapError, "left the fixed historical total"):
            overlap.check_frames(mixed["policies"], mixed["crossTabs"]["denominators"])

    def test_unknown_witness_ratios_use_their_own_denominators_and_same_numerator(self) -> None:
        policies = self.result["policies"]
        either = policies["omit-either"]
        self.assertEqual(either["machineOnly"]["unknownWitnessed"], {"numerator": 724, "denominator": 1358})
        self.assertEqual(either["symmetric"]["unknownWitnessed"], {"numerator": 724, "denominator": 760})
        for key, value, message in (("denominator", 760, "machine-only unknown ratio"),
                                    ("numerator", 723, "unknown numerators must agree")):
            mixed = json.loads(json.dumps(policies))
            mixed["omit-either"]["machineOnly"]["unknownWitnessed"][key] = value
            with self.subTest(key), self.assertRaisesRegex(OverlapError, message):
                overlap.check_frames(mixed, self.result["crossTabs"]["denominators"])

    def test_replay_inputs_are_bound_to_the_verified_measurement(self) -> None:
        measurement, inputs, model = self.retained
        self.assertEqual(model["modelSha256"], dev.HISTORICAL_MODEL_SHA256)
        self.assertEqual(len(inputs.starts), model["modelFunctions"])
        self.assertEqual(self.report["source"]["inventorySha256"], measurement["inventory"]["sha256"])
        self.assertEqual(overlap.digest(inputs.matched | set(inputs.unknown) | set(inputs.excluded)), dev.HISTORICAL_SET_SHA256["recovered"])

    def test_output_is_deterministic_and_cli_matches_it(self) -> None:
        payload = dev.canonical_text(self.report)
        self.assertEqual(payload, dev.canonical_text(overlap.measure_overlap(self.retained)))
        self.assertTrue(payload.isascii())
        for private in (str(ROOT), "/home/", "/tmp/"):
            self.assertNotIn(private.encode(), payload)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            target = Path(directory) / "overlap.json"
            completed = subprocess.run(COMMAND + ["--output", str(target)], cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(target.read_bytes(), payload)
            again = subprocess.run(COMMAND + ["--output", str(target)], cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(again.returncode, 1)
            self.assertIn("output already exists", again.stderr)
            outside = ROOT / "overlap-outside.json"
            refused = subprocess.run(COMMAND + ["--output", str(outside)], cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(refused.returncode, 1)
            self.assertFalse(outside.exists())

    def test_the_command_fails_without_a_fabricated_report(self) -> None:
        verifier = dev.machine_verifier()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory, mock.patch.object(
                verifier, "verify_git_object", side_effect=verifier.VerificationError("object missing")):
            target = Path(directory) / "never.json"
            with contextlib.redirect_stderr(io.StringIO()) as captured:
                self.assertEqual(overlap.main(["--output", str(target)]), 1)
            self.assertIn("machine component verification failed", captured.getvalue())
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
