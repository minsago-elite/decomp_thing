"""Offline authored checks for masked historical-review packet controls."""

from __future__ import annotations

import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from oracle.call_pairs.historical_packets import build_packets, common, replay, review


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "benchmarks/call-pairs/development/historical-packets"
PIN = "133a15a111dc29eb883fb951f25592336517b293c6ecfe14064df9b4cdd8ca59"


class HistoricalPacketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = ROOT / "build/tmp"
        cls.scratch.mkdir(parents=True, exist_ok=True)
        cls.source = common.load_source(FIXTURES / "source.json", PIN)
        common.validate_source(cls.source)
        cls.hidden = common.read_json(FIXTURES / "hidden.json")
        cls.public, cls.routing = build_packets.build(cls.source, PIN)
        cls.report = replay.replay(cls.source, PIN, cls.public, cls.routing, cls.scratch)

    def test_stipulations_stay_separate_from_scoped_observations(self):
        rows = self.report["cases"]
        self.assertEqual(self.hidden["inline-repeat"]["stipulation"], "stipulated-ordinary-call")
        call_sites = rows["inline-repeat"]["observations"]["call"]
        self.assertEqual(call_sites, [[0, "e8fb0f0000", 4096], [5, "e8f60f0000", 4096]])
        self.assertEqual(len(self.hidden["inline-repeat"]["callSiteRecords"]), 1)
        self.assertEqual(rows["inline-repeat"]["observations"]["otherTransfer"], [[10, "e9f10f0000", 4096]])
        self.assertFalse(rows["inline-repeat"]["observations"]["noCandidate"])

        self.assertEqual(self.hidden["genuine-negative"]["stipulation"], "stipulated-no-ordinary-call")
        self.assertEqual(rows["genuine-negative"]["observations"],
                         {"call": [], "otherTransfer": [], "noCandidate": True})
        self.assertEqual(rows["genuine-negative"]["search"]["windows"],
                         [[0, "e8fc0d0000", 3585, "instruction-start"]])
        self.assertEqual(rows["genuine-negative"]["search"]["examinedStarts"], 8)
        self.assertTrue(rows["jump-only"]["observations"]["noCandidate"])
        self.assertEqual(rows["jump-only"]["observations"]["otherTransfer"], [[0, "e9fb030000", 1024]])
        self.assertEqual(rows["backward-call"]["observations"]["call"], [[0, "e8fbfeffff", -256]])
        self.assertNotIn("stipulation", common.encode(self.report).decode())

    def test_disjoint_ranges_and_exact_domain(self):
        row = self.report["cases"]["split"]
        self.assertEqual(row["search"]["ranges"], [[0, 2], [128, 134]])
        self.assertEqual(row["search"]["examinedStarts"], 8)
        self.assertEqual(row["observations"]["call"], [[128, "e87b0e0000", 3840]])
        image = self.report["identities"]["link"]["imageSha256"]
        self.assertNotEqual(common.scope_identity(image, [[0x1100, 0x1102]]), row["scopeSha256"])
        self.assertEqual(row["scopeSha256"],
                         common.scope_identity(image, [[0x1100, 0x1102], [0x1180, 0x1186]]))

    def test_incomplete_scope_and_unsupported_windows_block_absence(self):
        expected = {
            "embedded": "possible-call-window",
            "incomplete-caller": "unknown-extent",
            "disputed": "unconfirmed-ownership",
            "ambiguous-alias": "competing-owner",
            "unstable": "unstable-bytes",
            "endpoints-alone": "missing-scope",
            "unsupported-prefix": "unsupported-prefix",
            "fragment-end": "incomplete-window",
            "boundary-conflict": "boundary-evidence-conflict",
        }
        for name, reason in expected.items():
            with self.subTest(case=name):
                case = self.report["cases"][name]
                self.assertEqual(case["observations"], {"call": [], "noCandidate": False, "otherTransfer": []})
                self.assertIn(reason, case["search"]["blockingReasons"])
        rows = self.report["cases"]
        self.assertEqual(rows["embedded"]["search"]["windows"], [[1, "e8fa0c0000", 3328, "embedded"]])
        self.assertEqual(rows["fragment-end"]["search"]["windows"], [[1, "e8", None, "incomplete-window"]])
        self.assertEqual(rows["unsupported-prefix"]["search"]["windows"],
                         [[1, "e8fa050000", None, "unsupported-prefix"]])
        unstable_form = rows["unstable"]["forms"]["a"]
        self.assertEqual(self.public["reviewers"]["a"][unstable_form]["fragments"][0]["unstable"], [[2, 4]])

    def test_return_at_next_entry_is_never_a_site_association(self):
        row = self.report["cases"]["return-boundary"]
        self.assertEqual(self.hidden["return-boundary"]["callSiteRecords"], [{"returnRva": 0x1905}])
        self.assertIn(0x1905, [section["start"] for section in self.source["image"]["sections"]])
        self.assertEqual(row["observations"]["call"], [[0, "e8fb060000", 1792]])
        result = review.concordance(self.report, review.scripted_forms(self.report))
        self.assertEqual(result["cases"]["return-boundary"]["questions"]["call"],
                         {"formStates": ["supported", "unsupported"], "result": "discordant"})

    def test_concordance_conflict_and_denominators(self):
        forms = review.scripted_forms(self.report)
        result = review.concordance(self.report, forms)
        rows = result["cases"]
        self.assertEqual(result["originalForms"], forms)
        self.assertEqual(rows["inline-repeat"]["questions"]["call"]["result"], "corroborated")
        self.assertEqual(rows["inline-repeat"]["questions"]["otherTransfer"]["result"], "corroborated")
        self.assertEqual(rows["genuine-negative"]["questions"]["noCandidate"]["result"], "corroborated")
        self.assertTrue(rows["split"]["scopeConflict"])
        self.assertEqual(rows["split"]["questions"]["noCandidate"]["result"], "discordant")
        self.assertTrue(rows["backward-call"]["callAbsenceConflict"])
        self.assertEqual(rows["backward-call"]["questions"]["noCandidate"]["result"], "discordant")
        self.assertEqual(rows["endpoints-alone"]["questions"]["call"]["formStates"], ["abstaining", "missing"])
        self.assertEqual(rows["withheld"]["questions"]["call"]["formStates"], ["missing", "missing"])
        self.assertTrue(all(sum(counts.values()) == len(rows) for counts in result["questionCounts"].values()))

    def test_public_structure_and_withheld_membership(self):
        tables = self.public["reviewers"]
        self.assertTrue(set(tables["a"]).isdisjoint(tables["b"]))
        self.assertEqual({slot: len(packets) for slot, packets in tables.items()}, {"a": 15, "b": 15})
        withheld = self.report["cases"]["withheld"]
        self.assertEqual(withheld["state"], "withheld")
        self.assertNotIn("observations", withheld)
        allowed = {"formId", "scopeSha256", "target", "fragments", "gaps", "questions"}
        for reviewer, packets in tables.items():
            self.assertNotIn(withheld["forms"][reviewer], packets)
            for form in packets.values():
                self.assertEqual(form.keys(), allowed)
                self.assertEqual(form["questions"], list(common.QUESTIONS))
                for fragment in form["fragments"]:
                    self.assertEqual(fragment.keys(), {
                        "start", "end", "bytes", "boundaries", "unstable", "ownershipConfirmed",
                    })
        data = common.encode(self.public)
        for marker in (b"PRIVATE_SYMBOL", b".o", b"private/", b"hidden-group", b"testedPrediction",
                       b"callSiteRecords", b"unseen-opinion", b"crosswalk", b"stipulation"):
            self.assertFalse(marker in data, f"unexpected public marker {marker!r}")
        for case in self.hidden:
            token = common.encode(case).strip()
            self.assertFalse(token in data.replace(token + b":", b""),
                             f"unexpected public case identifier {case}")

    def test_reject_mutated_packets_and_fabricated_withheld_forms(self):
        split_id = self.report["cases"]["split"]["forms"]["a"]
        withheld_id = self.report["cases"]["withheld"]["forms"]["a"]
        changes = (
            ("changed domain", lambda table: table[split_id].update(scopeSha256="0" * 64)),
            ("omitted range", lambda table: table[split_id]["fragments"].pop()),
            ("incorrect target arithmetic", lambda table: table[split_id].update(target=3841)),
            ("inconsistent boundary evidence", lambda table: table[split_id]["fragments"][1].update(boundaries=[])),
            ("changed bytes", lambda table: table[split_id]["fragments"][1].update(bytes="e87a0e0000c3")),
            ("discarded form", lambda table: table.pop(split_id)),
            ("fabricated withheld form", lambda table: table.update({withheld_id: table[split_id]})),
            ("injected hidden data", lambda table: table[split_id].update(group="hidden-group-1")),
        )
        for name, mutate in changes:
            with self.subTest(mutation=name):
                public = copy.deepcopy(self.public)
                mutate(public["reviewers"]["a"])
                with self.assertRaisesRegex(common.EvidenceError, "packet differs|public membership"):
                    replay.replay(self.source, PIN, public, self.routing, self.scratch)

    def test_reject_stale_source_and_unavailable_routing(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
            path = Path(directory) / "source.json"
            path.write_bytes((FIXTURES / "source.json").read_bytes() + b"\n")
            with self.assertRaisesRegex(common.EvidenceError, "source digest mismatch"):
                common.load_source(path, PIN)
        changed = copy.deepcopy(self.routing)
        changed["identities"]["link"]["sourceRevision"] = "different-link"
        with self.assertRaisesRegex(common.EvidenceError, "stale source"):
            replay.replay(self.source, PIN, self.public, changed, self.scratch)
        changed = copy.deepcopy(self.routing)
        withheld_id = self.report["cases"]["withheld"]["forms"]["b"]
        del changed["crosswalk"]["b"][withheld_id]
        with self.assertRaisesRegex(common.EvidenceError, "crosswalk source or availability"):
            replay.replay(self.source, PIN, self.public, changed, self.scratch)

    def test_cli_hidden_label_permutation_and_independent_verify(self):
        with tempfile.TemporaryDirectory(prefix="packet-test-", dir=ROOT / "build") as directory:
            base, permuted = (Path(directory) / name for name in ("base", "permuted"))
            prefix = [sys.executable, "-B", "-m", "oracle.call_pairs.historical_packets"]
            source = ["--source", str(FIXTURES / "source.json"), "--source-sha256", PIN]
            hidden = ["--hidden", str(FIXTURES / "hidden.json")]
            summaries = []
            for path, options in ((base, []), (permuted, ["--permute-hidden"])):
                output = ["--output", str(path)]
                args = [*prefix, "demo", *source, *output, *hidden, *options]
                summaries.append(subprocess.check_output(args, cwd=ROOT))
                checked = subprocess.check_output([*prefix, "verify", *source, *output], cwd=ROOT)
                self.assertEqual(checked, summaries[-1])
            self.assertEqual(*summaries)
            for name in ("packets", "routing", "audit", "concordance"):
                self.assertEqual((base / f"{name}.json").read_bytes(), (permuted / f"{name}.json").read_bytes())
            self.assertNotEqual((base / "hidden.json").read_bytes(), (permuted / "hidden.json").read_bytes())
