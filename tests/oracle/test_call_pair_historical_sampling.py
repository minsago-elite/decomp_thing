import itertools
import unittest
from collections import Counter
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from math import comb

from oracle.call_pairs.historical_sampling.allocation import (
    AGGREGATES, CELLS, EXCLUSIONS, Allocation, CallerClass, Case, Cell, Group,
    allocate, frame_digest, replay,
)
from oracle.call_pairs.historical_sampling.limits import completion_limits, inclusive_limits
from oracle.call_pairs.historical_sampling.responses import (
    Answer, Check, Choice, Domain, Form, Indicator, Question, Site, account,
)


MAIN = Cell(Group.WITNESSED_KNOWN, CallerClass.NEITHER)
CENSUS = Cell(Group.OUTSIDE_RECOVERY, CallerClass.NEITHER)
EXCLUDED = Cell(Group.EXCLUDED, CallerClass.NO_ROOT, EXCLUSIONS[-1])
PAIR = ("s0001", "s0002")
DOMAIN = Domain("authored-image", ((0, 32),))
WIDER_DOMAIN = Domain("authored-image", ((0, 32), (40, 45)))
OTHER_IMAGE = Domain("authored-other-image", DOMAIN.ranges)
CALL = Answer(Choice.CALL, Site(DOMAIN, 3, b"abc", PAIR[1]))
OTHER = Answer(Choice.OTHER, Site(DOMAIN, 14, b"de", PAIR[1]))
ABSENCE = Answer(Choice.NO_CANDIDATE, DOMAIN)
ABSTAIN = Answer(Choice.ABSTAIN)
NO_OTHER = Answer(Choice.NO_OTHER_REPORTED)


def supplied_replay(frame, tape):
    return replay(frame, tape, expected_frame_sha256=frame_digest(frame),
                  expected_tape_sha256=sha256(b"".join(value for _, value in tape)).hexdigest())


def form(reviewer, call, other=NO_OTHER, **kwargs):
    return Form(PAIR, reviewer, call, other, **kwargs)


def check(reviewer, answer, question=Question.CALL, *, identity=None, passed=True):
    return Check(PAIR, reviewer, question, answer.choice, answer.citation,
                 identity or f"authored-{reviewer}-{question}", passed)


class AllocationTests(unittest.TestCase):
    def test_historical_matrix_reconciles_without_keys(self):
        rows = allocate(AGGREGATES)
        self.assertEqual(len(rows), 60)
        self.assertEqual(sum(row.population == 0 for row in rows), 37)
        self.assertEqual(sum(row.population for row in rows), 8936)
        main = [row for row in rows if row.cell.group != Group.EXCLUDED]
        excluded = [row for row in rows if row.cell.group == Group.EXCLUDED]
        self.assertEqual([sum(row.population for row in main if row.cell.group == g)
                          for g in list(Group)[:-1]], [31, 1077, 5309, 227, 281])
        self.assertEqual(sum(row.population for row in main), 6925)
        self.assertEqual(sum(row.population for row in excluded), 2011)
        self.assertEqual(sum(row.sample for row in main[:10]), 1108)
        self.assertEqual(sum(row.sample for row in main[10:]), 293)
        self.assertEqual(sum(row.sample for row in main), 1401)
        self.assertEqual(sum(row.sample for row in excluded), 77)
        self.assertEqual(sum(row.population > 0 for row in excluded), 13)
        self.assertEqual(sum(row.population for row in excluded
                             if row.cell.caller_class == CallerClass.NO_ROOT), 6)
        self.assertEqual([sum(row.population for row in excluded if row.cell.caller_class == flag)
                          for flag in CallerClass], [1498, 1, 506, 0, 6])
        self.assertEqual([sum(row.population for row in excluded if row.cell.reasons == reasons)
                          for reasons in EXCLUSIONS], [33, 1697, 210, 10, 55, 5, 1])
        self.assertEqual([(row.cell, row.population, row.sample) for row in main
                          if 0 < row.sample < row.population], [
            (MAIN, 4548, 64),
            (Cell(Group.WITNESSED_KNOWN, CallerClass.TRAVERSAL), 761, 64),
            (Cell(Group.UNWITNESSED_KNOWN, CallerClass.TRAVERSAL), 227, 64),
            (Cell(Group.UNWITNESSED_UNKNOWN, CallerClass.TRAVERSAL), 244, 64),
        ])
        for row in rows:
            with self.subTest(cell=row.cell):
                if row.population == 0:
                    self.assertIsNone(row.inclusion_probability)
                    self.assertIsNone(row.weight)
                else:
                    self.assertEqual(row.inclusion_probability, Fraction(row.sample, row.population))
                    self.assertEqual(row.weight, Fraction(row.population, row.sample))
                    self.assertEqual(row.inclusion_probability * row.weight, 1)

    def test_both_flags_stay_in_their_own_cells_and_caps_apply(self):
        counts = dict.fromkeys(CELLS, 0)
        both = Cell(Group.WITNESSED_KNOWN, CallerClass.BOTH)
        for flag in CallerClass:
            counts[Cell(Group.EXCLUDED, flag, EXCLUSIONS[0])] = 11
        counts.update({MAIN: 66, both: 2, CENSUS: 100})
        rows = {row.cell: row for row in allocate(counts)}
        self.assertEqual(rows[MAIN], Allocation(MAIN, 66, 64))
        self.assertEqual(rows[both], Allocation(both, 2, 2))
        self.assertEqual(rows[CENSUS].weight, 1)
        self.assertTrue(all(row.sample == 8 for cell, row in rows.items()
                            if cell.reasons == EXCLUSIONS[0]))
        del counts[MAIN]
        with self.assertRaisesRegex(ValueError, "full cell matrix"):
            allocate(counts)

    def test_replay_caps_order_and_direction(self):
        frames = tuple(Case(("s0001", f"s{i:04d}"), MAIN) for i in range(65))
        frames += (Case(("s0002", "s0001"), CENSUS),)
        tape = tuple((case.key, value.to_bytes(16, "big"))
                     for case, value in zip(frames, range(256, 190, -1), strict=True))
        result = supplied_replay(frames[::-1], tape)
        self.assertEqual(result.selected, frames[1:])
        self.assertEqual(result, supplied_replay(frames, tape))
        rows = {row.cell: row for row in result.allocations}
        self.assertEqual(rows[MAIN].inclusion_probability, Fraction(64, 65))
        self.assertEqual(rows[MAIN].weight, Fraction(65, 64))
        self.assertEqual(rows[CENSUS].weight, 1)

    def test_replay_rejects_mutations_with_frozen_hashes(self):
        a = Case(("s0001", "s0002"), MAIN)
        b = Case(("s0002", "s0001"), EXCLUDED)
        frames = (a, b)
        tape = ((a.key, bytes(16)), (b.key, b"\x00" * 15 + b"\x01"))
        frame_sha = sha256(
            b'[[["s0001","s0002"],"witnessed-known","neither",[]],'
            b'[["s0002","s0001"],"excluded","no-root",'
            b'["caller-outside-oracle","callee-outside-oracle"]]]'
        ).hexdigest()
        tape_sha = sha256(b"\x00" * 31 + b"\x01").hexdigest()
        hashes = dict(expected_frame_sha256=frame_sha, expected_tape_sha256=tape_sha)
        self.assertEqual(replay(frames, tape, **hashes).selected, frames)
        changed = replace(b, key=("s0002", "s0009"))
        inconsistent = Case(("s0001", "s0005"), EXCLUDED)
        for name, cases, priorities, error in (
            ("duplicate frame", (a, a), tape, "duplicate frame"),
            ("duplicate tape", frames, (tape[0], tape[0]), "canonical order"),
            ("missing tape entry", frames, tape[:1], "canonical order"),
            ("reordered tape", frames, tape[::-1], "canonical order"),
            ("tied across cells", frames, (tape[0], (b.key, tape[0][1])), "tied"),
            ("short priority", frames, (tape[0], (b.key, b"short")), "16 bytes"),
            ("changed priority", frames, (tape[0], (b.key, b"\x01" * 16)), "tape commitment"),
            ("coordinated deletion", frames[:1], tape[:1], "frame commitment"),
            ("key substitution", (a, changed), (tape[0], (changed.key, tape[1][1])), "frame commitment"),
            ("cell substitution", (a, replace(b, cell=CENSUS)), tape, "frame commitment"),
            ("caller flag mismatch", (a, inconsistent), tape, "caller class"),
            ("non-authored key", (replace(a, key=("0x1000", "0x2000")), b), tape, "authored endpoint"),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, error):
                replay(cases, priorities, **hashes)


class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.selection = supplied_replay((Case(PAIR, CENSUS),), ((PAIR, bytes(16)),))

    def test_cooccurrence_and_evidence_identity(self):
        forms = (form(1, CALL, OTHER), form(2, CALL, OTHER))
        checks = tuple(check(reviewer, answer, question)
                       for reviewer in (1, 2)
                       for question, answer in ((Question.CALL, CALL), (Question.OTHER, OTHER)))
        pair, = account(self.selection, forms, reversed(checks)).pairs
        self.assertEqual(pair.forms, forms)
        self.assertEqual(pair.checks, checks)
        self.assertEqual(pair.indicators, {
            Indicator.AGREEMENT: True, Indicator.CONFLICT: False, Indicator.ABSTENTION: False,
            Indicator.CALL: True, Indicator.NO_CANDIDATE: False, Indicator.OTHER: True,
        })

    def test_same_target_with_different_or_unsupported_site_is_unresolved(self):
        for answer, receipt in (
            (CALL, None),
            (CALL, check(2, CALL, passed=False)),
            (CALL, check(2, CALL, identity=check(1, CALL).identity)),
            (CALL, check(2, replace(CALL, citation=replace(CALL.citation, instruction=b"xyz")))),
            (replace(CALL, citation=replace(CALL.citation, offset=4)), None),
            (replace(CALL, citation=replace(CALL.citation, target="s0003")), None),
        ):
            with self.subTest(answer=answer, receipt=receipt):
                forms = (form(1, CALL), form(2, answer))
                pair, = account(self.selection, forms, [check(1, CALL)] +
                                ([receipt] if receipt else [])).pairs
                self.assertEqual(pair.forms, forms)
                self.assertTrue(pair.indicators[Indicator.AGREEMENT])
                self.assertFalse(pair.indicators[Indicator.CALL])
                self.assertEqual(pair.unsubstantiated_agreements, (Question.CALL,))
        shifted = replace(CALL, citation=replace(CALL.citation, offset=5))
        pair, = account(self.selection, [form(1, CALL), form(2, shifted)],
                        [check(1, CALL), check(2, shifted)]).pairs
        self.assertEqual(pair.evidence_disagreements, (Question.CALL,))
        self.assertFalse(pair.indicators[Indicator.CALL])

    def test_scoped_absence_requires_matching_domain_and_both_checks(self):
        for domain, passed, expected in (
            (DOMAIN, True, True),
            (DOMAIN, False, False),
            (WIDER_DOMAIN, True, False),
            (OTHER_IMAGE, True, False),
        ):
            with self.subTest(domain=domain, passed=passed):
                answer = Answer(Choice.NO_CANDIDATE, domain)
                pair, = account(self.selection, [form(1, ABSENCE), form(2, answer)],
                                [check(1, ABSENCE), check(2, answer, passed=passed)]).pairs
                self.assertIs(pair.indicators[Indicator.NO_CANDIDATE], expected)
                self.assertTrue(pair.indicators[Indicator.AGREEMENT])
                self.assertEqual(pair.evidence_disagreements,
                                 () if domain == DOMAIN else (Question.CALL,))
        self.assertNotEqual(DOMAIN.digest, WIDER_DOMAIN.digest)
        self.assertNotEqual(DOMAIN.digest, OTHER_IMAGE.digest)

    def test_preserve_conflicts_and_report_affected_indicators_as_unresolved(self):
        forms = (form(1, CALL, OTHER), form(2, ABSENCE, OTHER))
        pair, = account(self.selection, forms, [
            check(1, CALL), check(2, ABSENCE),
            check(1, OTHER, Question.OTHER), check(2, OTHER, Question.OTHER),
        ]).pairs
        self.assertEqual(pair.forms, forms)
        self.assertFalse(pair.indicators[Indicator.AGREEMENT])
        self.assertTrue(pair.indicators[Indicator.CONFLICT])
        self.assertFalse(pair.indicators[Indicator.CALL])
        self.assertFalse(pair.indicators[Indicator.NO_CANDIDATE])
        self.assertTrue(pair.indicators[Indicator.OTHER])

        same_site = Answer(Choice.OTHER, CALL.citation)
        pair, = account(self.selection, [form(1, CALL, same_site), form(2, CALL, same_site)], [
            check(1, CALL), check(2, CALL),
            check(1, same_site, Question.OTHER), check(2, same_site, Question.OTHER),
        ]).pairs
        self.assertTrue(pair.indicators[Indicator.CONFLICT])
        self.assertFalse(pair.indicators[Indicator.CALL])
        self.assertFalse(pair.indicators[Indicator.OTHER])

        different_scope = Answer(Choice.NO_CANDIDATE, WIDER_DOMAIN)
        pair, = account(self.selection, [form(1, CALL), form(2, different_scope)], [
            check(1, CALL), check(2, different_scope),
        ]).pairs
        self.assertFalse(pair.indicators[Indicator.CONFLICT])
        self.assertEqual(pair.evidence_disagreements, (Question.CALL,))

    def test_missing_incomplete_compromised_and_abstaining_are_distinct(self):
        for forms, states, missing_keys, expected_abstention in (
            ([], {"missing": 2}, 1, None),
            ([form(1, ABSTAIN, None)], {"incomplete": 1, "missing": 1}, 1, True),
            ([form(1, ABSTAIN)], {"complete": 1, "missing": 1}, 1, True),
            ([form(1, ABSTAIN, compromise="authored exposure"), form(2, None)],
             {"compromised": 1, "incomplete": 1}, 0, None),
        ):
            with self.subTest(forms=forms):
                report = account(self.selection, forms, [])
                pair, = report.pairs
                self.assertEqual(pair.forms, tuple(next((f for f in forms if f.reviewer == r), None)
                                                   for r in (1, 2)))
                row = next(cell for cell in report.cells if cell.allocation.cell == CENSUS)
                self.assertEqual(row.form_states, states)
                self.assertEqual(row.keys_with_missing_forms, missing_keys)
                self.assertIs(pair.indicators[Indicator.ABSTENTION], expected_abstention)
                agreement = row.outcomes[Indicator.AGREEMENT]
                self.assertEqual((agreement.events, agreement.nonevents, agreement.unavailable),
                                 (0, 0, 1))
                self.assertEqual(agreement.sample_completions, (0, 1))
                self.assertIsNone(agreement.population_limits)

        pair, = account(self.selection, [form(1, CALL, None), form(2, CALL, OTHER)], [
            check(1, CALL), check(2, CALL), check(2, OTHER, Question.OTHER),
        ]).pairs
        self.assertIsNone(pair.indicators[Indicator.CALL])
        self.assertIsNone(pair.indicators[Indicator.OTHER])

    def test_census_missing_transfer_and_failed_replay_have_distinct_bounds(self):
        for answer, passed, expected_conflict, expected_corrob, unsupported_keys in (
            (ABSENCE, True, (0, 0), (1, 1), 0),
            (CALL, True, (0, 1), (0, 1), 0),
            (CALL, False, (0, 1), (0, 0), 1),
        ):
            with self.subTest(answer=answer, passed=passed):
                report = account(self.selection, [form(1, answer), form(2, answer, None)],
                                 [check(1, answer), check(2, answer, passed=passed)])
                row = next(cell for cell in report.cells if cell.allocation.cell == CENSUS)
                choice = Indicator.NO_CANDIDATE if answer == ABSENCE else Indicator.CALL
                self.assertEqual(row.outcomes[Indicator.CONFLICT].sample_completions,
                                 expected_conflict)
                self.assertEqual(row.outcomes[choice].sample_completions, expected_corrob)
                self.assertEqual(row.keys_with_unsupported_evidence, unsupported_keys)
                self.assertEqual(row.keys_with_missing_forms, 0)
                self.assertEqual(row.form_states, {"complete": 1, "incomplete": 1})
                for outcome in row.outcomes.values():
                    self.assertEqual(outcome.events + outcome.nonevents + outcome.unavailable, 1)

        forms = [form(1, CALL), form(2, ABSENCE, None)]
        report = account(self.selection, forms, [check(1, CALL), check(2, ABSENCE)])
        row = next(cell for cell in report.cells if cell.allocation.cell == CENSUS)
        self.assertEqual(row.outcomes[Indicator.CONFLICT].events, 1)
        self.assertEqual(row.outcomes[Indicator.CONFLICT].unavailable, 0)
        self.assertEqual(row.keys_with_missing_forms, 0)
        self.assertEqual(row.keys_with_unsupported_evidence, 0)

    def test_bounds_against_exhaustive_authored_form_completions(self):
        overlap = replace(OTHER, citation=replace(OTHER.citation, offset=5))
        touches = replace(OTHER, citation=replace(OTHER.citation, offset=6))
        other_image_call = replace(CALL, citation=replace(CALL.citation, domain=OTHER_IMAGE))
        wider_call = replace(CALL, citation=replace(CALL.citation, domain=WIDER_DOMAIN))
        wrong_target = replace(CALL, citation=replace(CALL.citation, target="s0003"))
        wider_absence = Answer(Choice.NO_CANDIDATE, WIDER_DOMAIN)
        other_image_absence = Answer(Choice.NO_CANDIDATE, OTHER_IMAGE)
        sites = (CALL.citation, OTHER.citation, overlap.citation, touches.citation,
                 other_image_call.citation, wider_call.citation)
        options = {
            Question.CALL: (ABSTAIN, ABSENCE, wider_absence, other_image_absence,
                            *(Answer(Choice.CALL, site) for site in sites)),
            Question.OTHER: (ABSTAIN, NO_OTHER, *(Answer(Choice.OTHER, site) for site in sites)),
        }

        def choices_for_blank(reviewer, question):
            for answer in options[question]:
                receipt = (check(reviewer, answer, question, identity=f"new-{reviewer}-{question}")
                           if answer.citation is not None else None)
                yield answer, receipt
                if receipt is not None:
                    yield answer, replace(receipt, passed=False)

        def partials(reviewer):
            yield None, ()
            for call, other in (
                (None, None), (ABSTAIN, None), (None, ABSTAIN), (CALL, None), (ABSENCE, None),
                (ABSENCE, NO_OTHER), (CALL, NO_OTHER), (CALL, OTHER), (None, OTHER),
                (CALL, Answer(Choice.OTHER, CALL.citation)), (CALL, overlap), (CALL, touches),
                (ABSENCE, OTHER), (wider_absence, NO_OTHER), (other_image_call, NO_OTHER),
                (Answer(Choice.CALL), None), (wrong_target, NO_OTHER),
            ):
                receipts = tuple(check(reviewer, answer, question)
                                 for question, answer in ((Question.CALL, call), (Question.OTHER, other))
                                 if answer is not None and answer.citation is not None)
                yield form(reviewer, call, other), receipts
            yield form(reviewer, CALL, None), (check(reviewer, CALL, passed=False),)
            yield form(reviewer, CALL, None), (check(reviewer, CALL, identity="shared"),)
            yield form(reviewer, CALL, None), (check(reviewer, wider_call),)
            yield form(reviewer, CALL, None), ()
            yield form(reviewer, ABSTAIN, OTHER, compromise="authored exposure"), (
                check(reviewer, OTHER, Question.OTHER),
            )

        def completions(reviewer, submitted, receipts):
            if submitted is None or submitted.compromise is not None:
                submitted, receipts = form(reviewer, None, None), ()
            by_question = {receipt.question: receipt for receipt in receipts}
            slots = (
                ((answer, by_question.get(question)),) if answer is not None
                else choices_for_blank(reviewer, question)
                for question, answer in ((Question.CALL, submitted.call),
                                         (Question.OTHER, submitted.other_transfer))
            )
            return tuple(itertools.product(*slots))

        def completed_indicators(first, second):
            answers = [[answer for answer, _ in role] for role in (first, second)]
            choices = [[answer.choice for answer in role] for role in answers]
            flat = answers[0] + answers[1]
            absences = {answer.citation for answer in flat if answer.choice == Choice.NO_CANDIDATE}

            def coverage(kind):
                return {(site.domain.image, byte)
                        for answer in flat if answer.choice == kind
                        for site in (answer.citation,) if isinstance(site, Site)
                        for byte in range(site.offset, site.offset + len(site.instruction))}

            overlap_conflict = bool(coverage(Choice.CALL) & coverage(Choice.OTHER))
            absence_conflict = any(
                answer.choice == Choice.CALL and isinstance(answer.citation, Site)
                and answer.citation.target == PAIR[1] and answer.citation.domain in absences
                for answer in flat
            )

            def supported_match(slot, choice):
                (a, ra), (b, rb) = first[slot], second[slot]
                return (a.choice == choice and a == b and a.citation is not None
                        and (not isinstance(a.citation, Site) or a.citation.target == PAIR[1])
                        and ra is not None and rb is not None and ra.passed and rb.passed
                        and (ra.choice, ra.citation) == (a.choice, a.citation)
                        and (rb.choice, rb.citation) == (b.choice, b.citation)
                        and ra.identity != rb.identity)

            return {
                Indicator.AGREEMENT: choices[0] == choices[1],
                Indicator.CONFLICT: overlap_conflict or absence_conflict,
                Indicator.ABSTENTION: any(answer.choice == Choice.ABSTAIN for answer in flat),
                Indicator.CALL: supported_match(0, Choice.CALL) and not overlap_conflict,
                Indicator.NO_CANDIDATE: supported_match(0, Choice.NO_CANDIDATE),
                Indicator.OTHER: supported_match(1, Choice.OTHER) and not overlap_conflict,
            }

        for left, right in itertools.product(partials(1), partials(2)):
            forms = tuple(submitted for submitted, _ in (left, right) if submitted is not None)
            report = account(self.selection, forms, left[1] + right[1])
            pair, = report.pairs
            row = next(cell for cell in report.cells if cell.allocation.cell == CENSUS)
            possible = {indicator: set() for indicator in Indicator}
            for first, second in itertools.product(completions(1, *left), completions(2, *right)):
                for indicator, event in completed_indicators(first, second).items():
                    possible[indicator].add(event)
            with self.subTest(left=left, right=right):
                self.assertEqual(pair.forms, (left[0], right[0]))
                self.assertEqual(pair.checks, left[1] + right[1])
                for indicator, values in possible.items():
                    self.assertIs(pair.indicators[indicator],
                                  next(iter(values)) if len(values) == 1 else None, indicator)
                    self.assertEqual(row.outcomes[indicator].sample_completions,
                                     (int(min(values)), int(max(values))))

    def test_reject_duplicate_or_out_of_selection_records(self):
        outside = replace(form(1, CALL), key=("s0099", "s0100"))
        with self.assertRaisesRegex(ValueError, "original form"):
            account(self.selection, [outside], [])
        with self.assertRaisesRegex(ValueError, "original form"):
            account(self.selection, [form(1, CALL)] * 2, [])
        with self.assertRaisesRegex(ValueError, "replay check"):
            account(self.selection, [], [check(1, CALL)])
        with self.assertRaisesRegex(ValueError, "replay check"):
            account(self.selection, [form(1, CALL)], [check(1, CALL)] * 2)

    def test_inference_gate_and_callers_across_cells(self):
        frames = tuple(Case(("s0001", f"s{i:04d}"), MAIN) for i in range(65))
        frames += (Case(("s0001", "s0090"), CENSUS), Case(("s0002", "s0090"), EXCLUDED))
        tape = tuple((case.key, rank.to_bytes(16, "big")) for rank, case in enumerate(frames))
        selection = supplied_replay(frames, tape)
        forms = [Form(case.key, reviewer, ABSTAIN, NO_OTHER)
                 for case in selection.selected for reviewer in (1, 2)]
        unconditional = account(selection, forms, [])
        conditional = account(selection, forms, [], assume_fixed_independent=True)
        self.assertEqual(conditional.caller_counts, (("s0001", 65), ("s0002", 1)))
        cells = {cell.allocation.cell: cell for cell in conditional.cells}
        main = cells[MAIN]
        abstention = main.outcomes[Indicator.ABSTENTION]
        self.assertEqual(main.caller_counts, (("s0001", 64),))
        self.assertEqual(abstention.sample_completions, (64, 64))
        self.assertEqual(abstention.population_estimate, 65)
        self.assertEqual(abstention.population_limits, (64, 65))
        self.assertEqual(cells[CENSUS].outcomes[Indicator.ABSTENTION].population_estimate, 1)
        self.assertIsNone(cells[CENSUS].outcomes[Indicator.ABSTENTION].population_limits)
        for row in (*unconditional.cells, cells[EXCLUDED]):
            self.assertTrue(all(outcome.population_estimate is None and outcome.population_limits is None
                                for outcome in row.outcomes.values()))

        no_forms = account(selection, [], [], assume_fixed_independent=True)
        cells = {cell.allocation.cell: cell for cell in no_forms.cells}
        self.assertEqual(cells[MAIN].outcomes[Indicator.AGREEMENT].sample_completions, (0, 64))
        self.assertEqual(cells[MAIN].outcomes[Indicator.AGREEMENT].population_limits, (0, 65))
        self.assertIsNone(cells[MAIN].outcomes[Indicator.AGREEMENT].population_estimate)
        self.assertEqual(cells[CENSUS].outcomes[Indicator.AGREEMENT].sample_completions, (0, 1))
        self.assertIsNone(cells[CENSUS].outcomes[Indicator.AGREEMENT].population_limits)
        self.assertEqual(cells[MAIN].keys_with_missing_forms, 64)
        self.assertEqual(cells[MAIN].form_states, {"missing": 128})

    def test_all_twenty_four_indicator_cells_receive_conditional_limits(self):
        cells = [row.cell for row in allocate(AGGREGATES)
                 if row.cell.group != Group.EXCLUDED and 0 < row.sample < row.population]
        frame = tuple(Case((f"s{caller:04d}", f"s{callee:04d}"), cell)
                      for caller, cell in enumerate(cells) for callee in range(100, 165))
        tape = tuple((case.key, rank.to_bytes(16, "big")) for rank, case in enumerate(frame))
        selection = supplied_replay(frame, tape)
        forms = [Form(case.key, reviewer, ABSTAIN, NO_OTHER)
                 for case in selection.selected for reviewer in (1, 2)]
        report = account(selection, forms, [], assume_fixed_independent=True)
        expected = {
            Indicator.ABSTENTION: (64, 65), Indicator.AGREEMENT: (64, 65),
            Indicator.CONFLICT: (0, 1), Indicator.CALL: (0, 1),
            Indicator.NO_CANDIDATE: (0, 1), Indicator.OTHER: (0, 1),
        }
        actual = {row.allocation.cell: {key: item.population_limits
                                       for key, item in row.outcomes.items()}
                  for row in report.cells if row.allocation.sample}
        self.assertEqual(actual, dict.fromkeys(cells, expected))


class LimitsTests(unittest.TestCase):
    def test_exhaustive_subset_enumeration_and_missing_envelope(self):
        # Enumerate actual subsets instead of using the implementation's
        # combinatorial PMF or monotone search.
        for population in range(15):
            for sample in range(population + 1):
                distributions = [
                    Counter(sum(index < total for index in subset)
                            for subset in itertools.combinations(range(population), sample))
                    for total in range(population + 1)
                ]
                by_count = {}
                for events in range(sample + 1):
                    accepted = []
                    for total, distribution in enumerate(distributions):
                        denominator = sum(distribution.values())
                        left = Fraction(sum(f for x, f in distribution.items() if x <= events),
                                        denominator)
                        right = Fraction(sum(f for x, f in distribution.items() if x >= events),
                                         denominator)
                        if min(left, right) >= Fraction(1, 960):
                            accepted.append(total)
                    expected = accepted[0], accepted[-1]
                    self.assertEqual(accepted, list(range(expected[0], expected[1] + 1)))
                    self.assertEqual(inclusive_limits(population, sample, events), expected)
                    by_count[events] = set(accepted)
                for total, distribution in enumerate(distributions):
                    covered = sum(frequency for events, frequency in distribution.items()
                                  if total in by_count[events])
                    self.assertGreaterEqual(Fraction(covered, sum(distribution.values())),
                                            1 - Fraction(2, 960))
                for missing in range(sample + 1):
                    for observed in range(sample - missing + 1):
                        completed = {observed + sum(bits)
                                     for bits in itertools.product((0, 1), repeat=missing)}
                        feasible = set().union(*(by_count[count] for count in completed))
                        actual = completion_limits(population, sample, observed, missing)
                        self.assertEqual(actual.sample_counts, (min(completed), max(completed)))
                        self.assertEqual(actual.population_limits, (min(feasible), max(feasible)))

    def test_inclusive_exact_tail_threshold(self):
        self.assertEqual(inclusive_limits(960, 1, 1), (1, 960))
        self.assertEqual(inclusive_limits(960, 1, 0), (0, 959))
        self.assertEqual(inclusive_limits(961, 1, 1), (2, 961))
        self.assertEqual(inclusive_limits(961, 1, 0), (0, 959))

    def test_worked_example_and_boundary_cases(self):
        published = [
            (3390, 4464), (3488, 4491), (3590, 4515), (3698, 4533), (3813, 4544),
        ]
        denominator = comb(4548, 64)
        for observed, (lower, upper) in enumerate(published, 58):
            self.assertEqual(inclusive_limits(4548, 64, observed), (lower, upper))
            # Independently check both included endpoints and both neighboring
            # exclusions against the full probability distribution.
            for total, included in ((lower - 1, False), (lower, True),
                                    (upper, True), (upper + 1, False)):
                distribution = {
                    count: Fraction(comb(total, count) * comb(4548 - total, 64 - count),
                                    denominator)
                    for count in range(65)
                }
                left = sum(p for x, p in distribution.items() if x <= observed)
                right = sum(p for x, p in distribution.items() if x >= observed)
                self.assertEqual(min(left, right) >= Fraction(1, 960), included)
        example = completion_limits(4548, 64, 58, 4)
        self.assertEqual(example.sample_counts, (58, 62))
        self.assertEqual(example.population_limits, (3390, 4544))
        self.assertEqual(completion_limits(5, 5, 2, 1).population_limits, (2, 3))
        self.assertEqual(completion_limits(4548, 64, 0, 64).population_limits, (0, 4548))
        with self.assertRaises(ValueError):
            completion_limits(8, 4, 3, 2)
        with self.assertRaises(ValueError):
            inclusive_limits(4, 5, 1)
