"""Controls for the offline historical call-pair measurement (#2131).

Everything reads retained development evidence. Nothing is captured, decoded or
fetched. The retained machine producer commit must be present locally, exactly
as for the component verifier's own tests.
"""

from __future__ import annotations

import contextlib
import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "oracle/gcc/16.2.0"
SCRATCH = ROOT / "build/call-pair-development-tests"

from oracle.gcc import call_pair_development as dev  # noqa: E402

COMMAND = [sys.executable, "-B", str(ROOT / "oracle/gcc/call_pair_development.py")]


def pair_rows(stored: dict, key: str) -> set[tuple[str, str]]:
    return {(row["callerRva"], row["calleeRva"]) for row in stored[key]}


class MeasurementTest(unittest.TestCase):
    """Runs the real offline measurement once; mutation controls reuse retained data."""

    @classmethod
    def setUpClass(cls) -> None:
        SCRATCH.mkdir(parents=True, exist_ok=True)
        cls.measurement = dev.measure()
        cls.stored = json.loads((PROFILE / "call-edge-score.json").read_bytes())
        cls.entries = [(int(row["callerRva"], 16), int(row["calleeRva"], 16)) for key in (
            "matchedEdges", "unknownRecoveredEdges", "fabricatedEdges", "excludedRecoveredEdges") for row in cls.stored[key]]
        cls.machine_report = json.loads(gzip.decompress((PROFILE / "machine-call-component-v1/driver-report.json.gz").read_bytes()))
        cls.evidence = json.loads((PROFILE / "machine-call-component-v1/evidence.json").read_bytes())
        oracle = json.loads((PROFILE / "function-recovery-oracle.json").read_bytes())
        cls.oracle_rows = {row["id"]: (None if row["rva"] is None else int(row["rva"], 16), row["exclusion"]) for row in oracle["functions"]}
        cls.image_base = int(cls.machine_report["imageBase"], 16)

    def setUp(self) -> None:
        self.ledger = dev.Ledger()
        self.stored_copy = copy.deepcopy(self.stored)

    def reconcile_historical(self, stored=None, entries=None, rescored=None, sha=None) -> dict:
        stored = self.stored if stored is None else stored
        return dev.reconcile_historical(stored, self.stored if rescored is None else rescored, self.entries if entries is None else entries,
                                        self.ledger, sha or hashlib.sha256(dev.historical_bytes(self.stored)).hexdigest())

    def reconcile_machine(self, report: dict, evidence: dict | None = None, oracle_rows: dict | None = None, image_base: int | None = None) -> dict:
        return dev.reconcile_machine(report, self.evidence if evidence is None else evidence,
                                     self.oracle_rows if oracle_rows is None else oracle_rows,
                                     self.image_base if image_base is None else image_base, self.ledger)

    # --- real retained case -------------------------------------------------

    def test_historical_v2_partitions_match_the_issue_totals(self) -> None:
        counts = self.measurement["historical"]["counts"]
        self.assertEqual(
            (counts["distinctRecoveredPairs"], counts["excluded"], counts["eligible"], counts["matched"], counts["unknown"],
             counts["fabricated"], counts["missingKnownPositives"], counts["tailMarkedReferencePairs"]),
            (8905, 2011, 6894, 5536, 1358, 0, 0, 10))
        self.assertEqual(counts["matched"] + counts["unknown"] + counts["fabricated"], counts["eligible"])
        self.assertEqual(counts["eligible"] + counts["excluded"], counts["distinctRecoveredPairs"])
        bounds = self.measurement["historical"]["precisionBounds"]
        self.assertEqual((bounds["lower"]["numerator"], bounds["lower"]["denominator"]), (5536, 6894))
        self.assertEqual((bounds["upper"]["numerator"], bounds["upper"]["denominator"]), (6894, 6894))
        recall = self.measurement["historical"]["knownPositiveRecall"]
        self.assertEqual((recall["numerator"], recall["denominator"]), (5536, 5536))

    def test_caller_gaps_keep_their_original_rows(self) -> None:
        coverage = self.measurement["historical"]["scoreableCallerCoverage"]
        self.assertEqual(coverage["rows"], self.stored["callerCoverage"])
        self.assertEqual(len(coverage["rows"]), 3284)
        unassigned = next(row for row in coverage["rows"] if row["callerRva"] == "0x107660")
        self.assertEqual(unassigned["unresolvedSiteKinds"], {"unassigned-call-site": 1})
        self.assertFalse(unassigned["negativeEvidenceComplete"])

    def test_machine_site_roots_and_pairs_reconcile(self) -> None:
        machine = self.measurement["machine"]
        self.assertEqual(machine["counts"], {
            "roots": 3430, "rawFunctionSymbols": 4069, "canonicalFunctions": 12844, "instructionAttempts": 223963,
            "physicalCallSites": 15376, "positiveInternalSites": 11174, "directedPairs": 6417, "unresolvedSites": 4202})
        self.assertEqual(sum(len(pair[2]) for pair in machine["pairs"]), 11174)
        self.assertEqual(len(machine["unresolvedSites"]), 4202)
        self.assertEqual(machine["zeroCallRoots"]["count"], 891)
        groups = machine["rootGroups"]
        self.assertEqual((groups["withOwnershipProblems"], groups["withTraversalStops"]), (12, 695))
        # The groups are reported with their measured overlap, never summed blindly.
        self.assertEqual(groups["inBothGroups"], 0)
        self.assertEqual(groups["inEitherGroup"], 707)
        self.assertEqual(sum(row[2] for row in machine["roots"]), 15376)
        self.assertEqual(sum(machine["dispositions"].values()), 15376)

    def test_missing_site_information_is_unavailable_and_counters_are_not_totalled(self) -> None:
        historical = self.measurement["historical"]
        self.assertTrue(historical["siteInformation"].startswith("unavailable"))
        self.assertTrue(historical["duplicates"]["referenceSide"].startswith("unavailable"))
        counters = historical["callSiteKindCounters"]
        self.assertIs(counters["additive"], False)
        self.assertNotIn("total", counters)
        # Excluded and unknown pairs carry disjoint reason sets, never per-code totals.
        for key in ("excludedReasonSetCounts", "unknownReasonSetCounts"):
            self.assertEqual(sum(historical[key].values()), historical["counts"][key.split("ReasonSet")[0]])

    def test_original_limits_and_shared_decoder_are_preserved(self) -> None:
        authority = self.measurement["authority"]
        for key in ("newCapture", "heldOutAccess", "newLabels", "historicalScorerChanged", "releaseEligible", "productionAccepted"):
            self.assertIs(authority[key], False, key)
        qualification = authority["originalQualification"]
        self.assertEqual((qualification["complete"], qualification["scored"], qualification["releaseEligible"]), (False, False, False))
        self.assertIn("production scoring remain open", qualification["limitation"])
        shared = self.measurement["provenance"]["sharedDecoder"]
        self.assertTrue(shared["sameGhidraArchive"])
        self.assertIn("not independent evidence", shared["limitation"])
        self.assertIs(self.measurement["machine"]["negativeCompleteness"], False)
        self.assertIn("cpe-v1", self.measurement["historical"]["semantics"]["notCpeV1"])

    def test_provenance_keeps_four_kinds_of_history_apart(self) -> None:
        provenance = self.measurement["provenance"]
        self.assertEqual(provenance["upstreamRevision"]["commit"], "78d4ac73dd391005b895a6148cd9831e28e1208b")
        machine = provenance["producerHistory"]["machineComponent"]
        self.assertEqual((machine["commit"], machine["tree"]), ("98597c5f1c2c5865d75a1338761af1715bc8ce77", "7dc2316e9f0d8d4a014feed10e4a0892c3ec7af5"))
        self.assertEqual(provenance["producerHistory"]["historicalModelExporter"]["sourceCommit"], "unavailable")
        self.assertIn("build observation", provenance["buildObservations"]["machineProducerJar"]["status"])
        self.assertNotIn("externalComponent", provenance["producerHistory"])
        self.assertIn("externalComponent", self.measurement["objectAvailability"])
        self.assertTrue(any("source-to-binary attestation" in item for item in provenance["unavailableAttestations"]))
        self.assertTrue(any("JVM version" in item for item in provenance["unavailableAttestations"]))

    def test_output_holds_no_private_runtime_paths(self) -> None:
        text = dev.canonical_text(self.measurement).decode("ascii")
        for forbidden in ("/home/", "bundleRoot", "ghidraArchivePath", "outputPath", "@"):
            self.assertNotIn(forbidden, text)

    def test_two_independent_runs_are_byte_identical(self) -> None:
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            outputs = []
            for name in ("first.json", "second.json"):
                target = Path(directory) / name
                result = subprocess.run([*COMMAND, "--output", str(target)], cwd=ROOT, capture_output=True, text=True, timeout=600,
                                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(SCRATCH)})
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append((target.read_bytes(), result.stdout.replace(str(target), "<output>")))
            self.assertEqual(outputs[0], outputs[1])
            self.assertEqual(outputs[0][0], dev.canonical_text(self.measurement))

    def test_output_is_new_and_confined_to_build(self) -> None:
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            target = Path(directory) / "x.json"
            dev.write_output(target, b"{}\n")
            with self.assertRaisesRegex(dev.MeasurementError, "already exists"):
                dev.write_output(target, b"{}\n")
        for outside in (PROFILE / "call-edge-score.json", ROOT / "oracle/gcc/new-output.json", Path("/") / "tmp-output.json", ROOT / "build/../x.json"):
            with self.assertRaisesRegex(dev.MeasurementError, "must be a new file under"):
                dev.write_output(outside, b"{}\n")
        self.assertTrue(hashlib.sha256((PROFILE / "call-edge-score.json").read_bytes()).hexdigest().startswith("35ea0fb20d45"))

    # --- wrong inputs --------------------------------------------------------

    def test_production_replay_model_cannot_replace_the_bound_model(self) -> None:
        replay_model = gzip.decompress((PROFILE / "production-function-replay/model.json.gz").read_bytes())
        self.assertEqual(hashlib.sha256(replay_model).hexdigest(), dev.REPLAY_MODEL_SHA256)
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path = Path(directory) / "model.json"
            path.write_bytes(replay_model)
            with self.assertRaisesRegex(dev.MeasurementError, "production replay model, not the bound historical model"):
                dev.measure(dev.input_paths(overrides={"historical-score-model": path}))

    def test_changed_or_swapped_inputs_fail_their_pinned_identity(self) -> None:
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            binding = (PROFILE / "surviving-symbol-identity-binding.json").read_bytes()
            changed = Path(directory) / "binding.json"
            changed.write_bytes(binding.replace(b"driver", b"drivex", 1))
            self.assertEqual(len(changed.read_bytes()), len(binding))
            with self.assertRaisesRegex(dev.MeasurementError, "historical-score-binding differs from its pinned identity"):
                dev.measure(dev.input_paths(overrides={"historical-score-binding": changed}))
        with self.assertRaisesRegex(dev.MeasurementError, "stripped-twin differs from its pinned identity"):
            dev.measure(dev.input_paths(overrides={"stripped-twin": PROFILE / "artifacts/gcc-driver.full"}))
        with self.assertRaisesRegex(dev.MeasurementError, "unknown input role"):
            dev.input_paths(overrides={"selected-model": PROFILE / "production-function-replay/model.json.gz"})

    def test_loaded_ranges_must_agree_with_the_twin_and_binding(self) -> None:
        elf = (PROFILE / "artifacts/gcc-driver.stripped").read_bytes()
        base, ranges, indexes = dev.load_ranges(elf)
        self.assertEqual((hex(base), ranges, indexes), ("0x400000", [(0x3000, 0x10EAC9)], [3]))
        with self.assertRaisesRegex(dev.MeasurementError, "not a little-endian ELF64"):
            dev.load_ranges(b"\x7fELF\x01\x01" + bytes(100))
        altered = bytearray(elf)
        program_header = int.from_bytes(elf[32:40], "little") + 56 * 3
        altered[program_header + 40:program_header + 48] = (0x10EAC9 + 1 - 0x3000).to_bytes(8, "little")
        _, moved, _ = dev.load_ranges(bytes(altered))
        self.assertNotEqual(moved, ranges)
        oracle = json.loads((PROFILE / "function-recovery-oracle.json").read_bytes())
        binding = json.loads((PROFILE / "surviving-symbol-identity-binding.json").read_bytes())
        manifest = json.loads((PROFILE / "oracle-manifest.json").read_bytes())
        data = {"stripped-twin": elf, "rich-twin": (PROFILE / "artifacts/gcc-driver.full").read_bytes(), "artifact-manifest": (PROFILE / "oracle-manifest.json").read_bytes()}
        dev.verify_target(data, oracle, binding, manifest, dev.Ledger())
        oracle["artifacts"]["stripped"]["executableRvaRanges"][0]["endExclusive"] = "0x10eaca"
        with self.assertRaisesRegex(dev.MeasurementError, "oracle-stripped-loaded-ranges"):
            dev.verify_target(data, oracle, binding, manifest, dev.Ledger())
        binding["targetDescriptor"]["imageBase"] = "0x500000"
        with self.assertRaisesRegex(dev.MeasurementError, "target-descriptor-digest"):
            dev.verify_target(data, json.loads((PROFILE / "function-recovery-oracle.json").read_bytes()), binding, manifest, dev.Ledger())

    # --- inconsistent coordinates --------------------------------------------

    def mutate_machine(self, mutate) -> dict:
        report = copy.deepcopy(self.machine_report)
        mutate(report)
        return report

    def first_positive(self, report: dict) -> dict:
        return next(call for call in report["calls"] if call["disposition"] == "positive-internal-exact-start")

    def collide_sites(self, report: dict) -> None:
        by_root: dict[str, list[dict]] = {}
        for call in report["calls"]:
            by_root.setdefault(call["callerRoot"], []).append(call)
        first, second = next(calls[:2] for calls in by_root.values() if len(calls) > 1)
        second.update(instructionRva=first["instructionRva"],
                      fallthroughAddress=hex(self.image_base + int(first["instructionRva"], 16) + second["instructionLength"]))

    def test_unmodified_machine_report_reconciles(self) -> None:
        self.assertEqual(self.reconcile_machine(self.machine_report)["counts"]["directedPairs"], 6417)

    def test_inconsistent_site_coordinates_are_rejected(self) -> None:
        cases = {
            "site-caller-identity": lambda r: self.first_positive(r).update(callerRva="0x3981"),
            "site-in-root-extent": lambda r: self.first_positive(r).update(instructionRva="0x1"),
            "site-fallthrough": lambda r: self.first_positive(r).update(fallthroughAddress="0x1"),
            "site-instruction-length": lambda r: self.first_positive(r).update(instructionLength=9),
            "site-target-coordinate": lambda r: self.first_positive(r).update(directTargetAddress="0x401000"),
            "site-target-identity": lambda r: self.first_positive(r).update(targetCanonicalId="function-rva-0x3a43"),
            "site-unique": self.collide_sites,
            "site-root-known": lambda r: r["calls"][0].update(callerRoot="symbol-root:missing"),
            "machine-image-base": lambda r: r.update(imageBase="0x500000"),
        }
        for name, mutate in cases.items():
            with self.subTest(name), self.assertRaisesRegex(dev.MeasurementError, name):
                self.reconcile_machine(self.mutate_machine(mutate), image_base=self.image_base)

    def test_canonical_identity_must_equal_the_function_oracle(self) -> None:
        rows = dict(self.oracle_rows)
        identifier = next(iter(rows))
        rows[identifier] = (rows[identifier][0] + 1 if rows[identifier][0] is not None else 1, rows[identifier][1])
        with self.assertRaisesRegex(dev.MeasurementError, "canonical-identity-matches-oracle"):
            self.reconcile_machine(self.machine_report, oracle_rows=rows)

    # --- omitted records ------------------------------------------------------

    def test_omitted_machine_records_are_rejected(self) -> None:
        cases = {
            "physical-sites": lambda r: r["calls"].pop(),
            "site-root-known|canonical-root-links|roots": lambda r: r["roots"].pop(0),
            "canonical-identity-matches-oracle": lambda r: r["canonicalPopulation"].pop(),
            "raw-function-symbols": lambda r: r["roots"][0]["origins"].clear(),
        }
        for name, mutate in cases.items():
            with self.subTest(name), self.assertRaisesRegex(dev.MeasurementError, name):
                self.reconcile_machine(self.mutate_machine(mutate))

    def test_omitted_historical_records_are_rejected(self) -> None:
        for key, pattern in (("matchedEdges", "recovered-partition-disjoint"), ("unknownRecoveredEdges", "recovered-partition-disjoint"),
                             ("excludedRecoveredEdges", "recovered-partition-disjoint"), ("oracleEdges", "reference-membership")):
            stored = copy.deepcopy(self.stored)
            stored[key].pop()
            with self.subTest(key), self.assertRaisesRegex(dev.MeasurementError, pattern):
                self.reconcile_historical(stored=stored)
        stored = copy.deepcopy(self.stored)
        stored["matchedEdges"].append(stored["matchedEdges"][0])
        with self.assertRaisesRegex(dev.MeasurementError, "stored-matched-has-no-repeats"):
            self.reconcile_historical(stored=stored)
        with self.assertRaisesRegex(dev.MeasurementError, "recovered-partition-disjoint"):
            self.reconcile_historical(entries=self.entries[:-1])

    # --- membership changed at fixed counts -----------------------------------

    def test_changed_historical_membership_at_fixed_counts_is_rejected(self) -> None:
        identity = ("callerRva", "calleeRva")

        def swap(stored: dict, first: str, second: str) -> None:
            one, other = stored[first][0], stored[second][0]
            for key in identity:
                one[key], other[key] = other[key], one[key]

        # A matched and an unknown pair trade places: every count and the union hold.
        stored = copy.deepcopy(self.stored)
        swap(stored, "matchedEdges", "unknownRecoveredEdges")
        self.assertEqual((len(stored["matchedEdges"]), len(stored["unknownRecoveredEdges"])), (5536, 1358))
        with self.assertRaisesRegex(dev.MeasurementError, "reference-membership"):
            self.reconcile_historical(stored=stored, rescored=stored)
        # An unknown and an excluded pair trade places: reference, counts and union all hold.
        stored = copy.deepcopy(self.stored)
        swap(stored, "unknownRecoveredEdges", "excludedRecoveredEdges")
        self.assertEqual((len(stored["unknownRecoveredEdges"]), len(stored["excludedRecoveredEdges"])), (1358, 2011))
        with self.assertRaisesRegex(dev.MeasurementError, "membership-digest-unknown"):
            self.reconcile_historical(stored=stored, rescored=stored)
        # One recovered pair is replaced by an unrelated pair.
        stored = copy.deepcopy(self.stored)
        stored["matchedEdges"][0]["calleeRva"] = "0xdeadbee"
        stored["oracleEdges"][0]["calleeRva"] = "0xdeadbee"
        with self.assertRaisesRegex(dev.MeasurementError, "recovered-membership"):
            self.reconcile_historical(stored=stored)

    def test_rerun_must_equal_the_retained_report(self) -> None:
        rescored = copy.deepcopy(self.stored)
        rescored["callerCoverage"][0]["completeEmittedCallCoverage"] = True
        with self.assertRaisesRegex(dev.MeasurementError, "rescored-equals-stored"):
            self.reconcile_historical(rescored=rescored)
        with self.assertRaisesRegex(dev.MeasurementError, "rescored-bytes-equal-stored-file"):
            self.reconcile_historical(sha="0" * 64)

    def test_changed_machine_pair_membership_at_fixed_counts_is_rejected(self) -> None:
        def exchange_targets(report: dict) -> None:
            sites: dict[tuple[str, str], list[dict]] = {}
            for call in report["calls"]:
                if call["disposition"] == "positive-internal-exact-start":
                    sites.setdefault((call["callerRva"], call["directTargetRva"]), []).append(call)
            single = [calls[0] for calls in sites.values() if len(calls) == 1]
            first = single[0]
            second = next(call for call in single if call["callerRva"] != first["callerRva"] and call["directTargetRva"] != first["directTargetRva"]
                          and (first["callerRva"], call["directTargetRva"]) not in sites and (call["callerRva"], first["directTargetRva"]) not in sites)
            for key in ("targetCanonicalId", "directTargetRva", "directTargetAddress", "directTargetAddresses", "rawPcodeCallTargetAddress"):
                first[key], second[key] = second[key], first[key]

        measured = self.reconcile_machine(self.machine_report)["counts"]
        changed = self.mutate_machine(exchange_targets)
        self.assertEqual(len([c for c in changed["calls"] if c["disposition"] == "positive-internal-exact-start"]), 11174)
        with self.assertRaisesRegex(dev.MeasurementError, "pair-membership-digest"):
            self.reconcile_machine(changed)
        self.assertEqual(measured["directedPairs"], 6417)

    # --- denominators -----------------------------------------------------------

    def test_incorrect_denominators_are_rejected(self) -> None:
        edits = {
            "summary-precisionBounds": lambda s: s["summary"]["precisionBounds"]["lower"].update(denominator=8905),
            "summary-recall": lambda s: s["summary"]["recall"].update(denominator=6894),
            "summary-scoredRecoveredCount": lambda s: s["summary"].update(scoredRecoveredCount=8905),
            "summary-precisionStatus": lambda s: s["summary"].update(precisionStatus="exact"),
            "summary-threshold": lambda s: s["summary"]["thresholdAssessment"].update(precision="pass"),
            "summary-referenceCount": lambda s: s["summary"].update(referenceCount=6894),
        }
        for name, edit in edits.items():
            stored = copy.deepcopy(self.stored)
            edit(stored)
            with self.subTest(name), self.assertRaisesRegex(dev.MeasurementError, name):
                self.reconcile_historical(stored=stored, rescored=stored)

    def test_tail_marks_and_counts_are_checked(self) -> None:
        stored = copy.deepcopy(self.stored)
        next(row for row in stored["oracleEdges"] if not row["tailCall"])["tailCall"] = True
        with self.assertRaisesRegex(dev.MeasurementError, "tail-marked-reference-pairs"):
            self.reconcile_historical(stored=stored, rescored=stored)

    # --- missing producer history ------------------------------------------------

    def test_missing_machine_producer_history_stops_the_command(self) -> None:
        verifier = dev.machine_verifier()
        error = verifier.VerificationError("object missing")
        with mock.patch.object(verifier, "verify_git_object", side_effect=error):
            with self.assertRaisesRegex(dev.MeasurementError, "machine component verification failed: recorded source commit"):
                dev.verify_component(PROFILE / "machine-call-component-v1/evidence.json", self.ledger)
        replay = dev.inventory_module()
        gaps = {"machine": ["commit 98597c5 is unavailable"], "study": [], "external": []}
        with mock.patch.object(replay, "verify_history", return_value=gaps):
            with self.assertRaisesRegex(dev.MeasurementError, "machine producer history is unavailable"):
                dev.history_status({}, {}, [])

    def test_missing_study_or_external_history_is_reported_not_hidden(self) -> None:
        replay = dev.inventory_module()
        gaps = {"machine": [], "study": ["commit b9a64e8 is unavailable"], "external": ["external history unchecked"]}
        with mock.patch.object(replay, "verify_history", return_value=gaps):
            status = dev.history_status({}, {}, ["oracle/gcc/16.2.0/external-call-component-v1/evidence.json"])
        self.assertEqual((status["machine"]["status"], status["study"]["status"], status["external"]["status"]),
                         ("available", "unavailable", "unavailable"))
        self.assertEqual(status["externalRetainedFiles"], "absent")
        self.assertEqual(status["study"]["gaps"], gaps["study"])

    def test_the_command_fails_without_a_fabricated_report(self) -> None:
        verifier = dev.machine_verifier()
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory, mock.patch.object(
                verifier, "verify_git_object", side_effect=verifier.VerificationError("object missing")):
            target = Path(directory) / "never.json"
            with contextlib.redirect_stderr(io.StringIO()) as captured:
                self.assertEqual(dev.main(["--output", str(target)]), 1)
            self.assertIn("machine component verification failed", captured.getvalue())
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
