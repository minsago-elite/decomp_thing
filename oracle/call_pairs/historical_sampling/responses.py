"""Account for two initial forms and evidence-linked authored replay outcomes."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from fractions import Fraction
from hashlib import sha256
import json

from .allocation import Allocation, Case, Cell, ENDPOINT, Group, Pair, Replay
from .limits import completion_limits


class Question(StrEnum):
    CALL = "call"
    OTHER = "other_transfer"


class Choice(StrEnum):
    CALL = "call-candidate"
    NO_CANDIDATE = "scoped-no-candidate"
    OTHER = "other-transfer"
    NO_OTHER_REPORTED = "no-other-transfer-reported"
    ABSTAIN = "abstain"


CHOICES = {
    Question.CALL: (Choice.CALL, Choice.NO_CANDIDATE, Choice.ABSTAIN),
    Question.OTHER: (Choice.OTHER, Choice.NO_OTHER_REPORTED, Choice.ABSTAIN),
}
AFFIRMATIVE = (Choice.CALL, Choice.OTHER)
ASSERTIONS = (*AFFIRMATIVE, Choice.NO_CANDIDATE)


@dataclass(frozen=True)
class Domain:
    image: str
    ranges: tuple[tuple[int, int], ...]

    def __post_init__(self) -> None:
        if not self.image or not self.ranges:
            raise ValueError("domain requires an authored image identity and ranges")
        previous_end = 0
        for start, end in self.ranges:
            if type(start) is not int or type(end) is not int or not previous_end <= start < end:
                raise ValueError("domain ranges must be ordered, nonoverlapping and nonempty")
            previous_end = end

    @property
    def digest(self) -> str:
        return sha256(json.dumps((self.image, self.ranges), separators=(",", ":"))
                      .encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Site:
    domain: Domain
    offset: int
    instruction: bytes
    target: str

    def __post_init__(self) -> None:
        if (type(self.offset) is not int or type(self.instruction) is not bytes or
                not 1 <= len(self.instruction) <= 15 or not ENDPOINT.fullmatch(self.target)):
            raise ValueError("site requires a whole authored instruction and exact target")
        if not any(start <= self.offset and self.end <= end for start, end in self.domain.ranges):
            raise ValueError("site must be wholly within a domain range")

    @property
    def end(self) -> int:
        return self.offset + len(self.instruction)


Citation = Site | Domain


@dataclass(frozen=True)
class Answer:
    choice: Choice
    citation: Citation | None = None


@dataclass(frozen=True)
class Form:
    key: Pair
    reviewer: int
    call: Answer | None
    other_transfer: Answer | None
    compromise: str | None = None


@dataclass(frozen=True)
class Check:
    """One authored independent replay outcome, linked to the exact assertion."""

    key: Pair
    reviewer: int
    question: Question
    choice: Choice
    citation: Citation
    identity: str
    passed: bool


class Indicator(StrEnum):
    AGREEMENT = "original-agreement"
    CONFLICT = "substantive-conflict"
    ABSTENTION = "explicit-abstention"
    CALL = "corroborated-call-candidate"
    NO_CANDIDATE = "corroborated-scoped-no-candidate"
    OTHER = "corroborated-other-transfer"


@dataclass(frozen=True)
class PairReview:
    case: Case
    forms: tuple[Form | None, Form | None]
    checks: tuple[Check, ...]
    unsupported: tuple[tuple[int, Question], ...]
    evidence_disagreements: tuple[Question, ...]
    unsubstantiated_agreements: tuple[Question, ...]
    indicators: dict[Indicator, bool | None]


def _form_state(form: Form | None) -> str:
    if form is None:
        return "missing"
    if form.compromise is not None:
        return "compromised"
    if form.call is None or form.other_transfer is None:
        return "incomplete"
    return "complete"


def _answer(form: Form | None, question: Question) -> Answer | None:
    return getattr(form, question.value) if form is not None else None


def _choice(answer: Answer | None) -> Choice | None:
    return answer.choice if answer is not None else None


def _citation_domain(evidence: Citation | None) -> Domain | None:
    return evidence.domain if isinstance(evidence, Site) else evidence


def _supported(
    key: Pair, answer: Answer, question: Question, check: Check | None
) -> bool:
    citation = answer.citation
    if answer.choice in AFFIRMATIVE:
        if not isinstance(citation, Site) or citation.target != key[1]:
            return False
    elif not isinstance(citation, Domain):
        return False
    return (check is not None and check.passed and check.choice == answer.choice
            and check.question == question and check.citation == citation)


def _corroborated(
    answers: tuple[Answer | None, ...], choice: Choice, supported: tuple[bool, ...],
    checks: tuple[Check | None, ...], overlap: bool | None,
) -> bool | None:
    if overlap is True or any(
        answer is not None and (answer.choice != choice or not passed)
        for answer, passed in zip(answers, supported, strict=True)
    ):
        return False
    first, second = answers
    if first is None or second is None:
        return None
    first_check, second_check = checks
    assert first_check is not None and second_check is not None
    if first.citation != second.citation or first_check.identity == second_check.identity:
        return False
    return None if overlap is None else True


def _opposed_calls(target: str, calls: tuple[Answer | None, ...]) -> bool | None:
    """An unanswered call question could oppose a same-domain assertion."""
    for call, absence in (calls, calls[::-1]):
        if call is not None and (call.choice != Choice.CALL or
                                 not isinstance(call.citation, Site) or
                                 call.citation.target != target):
            continue
        if absence is not None and (absence.choice != Choice.NO_CANDIDATE or
                                    not isinstance(absence.citation, Domain)):
            continue
        if call is None or absence is None:
            return None
        return call.citation.domain == absence.citation
    return False


def _possible_sites(
    answers: tuple[Answer | None, ...], choice: Choice
) -> tuple[Site | None, ...]:
    # A blank question could cite any suitable site. A fixed answer supplies
    # only its actual citation, if it asserts this transfer kind.
    return tuple(answer.citation if answer is not None else None for answer in answers
                 if answer is None or (answer.choice == choice and isinstance(answer.citation, Site)))


def _overlapping_sites(
    calls: tuple[Answer | None, ...], others: tuple[Answer | None, ...]
) -> bool | None:
    possible = False
    call_sites = _possible_sites(calls, Choice.CALL)
    other_sites = _possible_sites(others, Choice.OTHER)
    for call in call_sites:
        for other in other_sites:
            if call is None or other is None:
                possible = True
            elif (call.domain.image == other.domain.image and
                  call.offset < other.end and other.offset < call.end):
                return True
    return None if possible else False


def _review_pair(
    case: Case, forms: tuple[Form | None, Form | None],
    checks: dict[tuple[int, Question], Check],
) -> PairReview:
    usable = tuple(form if _form_state(form) != "compromised" else None for form in forms)
    answers = {q: tuple(_answer(form, q) for form in usable) for q in Question}
    receipts = {q: tuple(checks.get((reviewer, q)) for reviewer in (1, 2)) for q in Question}
    choices = {q: tuple(map(_choice, both)) for q, both in answers.items()}
    support = {}
    unsupported = []
    disagreements = []

    for question, (first, second) in answers.items():
        flags = []
        for reviewer, (answer, receipt) in enumerate(
            zip((first, second), receipts[question], strict=True), 1
        ):
            asserted = answer is not None and answer.choice in ASSERTIONS
            supported = asserted and _supported(case.key, answer, question, receipt)
            flags.append(supported)
            if asserted and not supported:
                unsupported.append((reviewer, question))
        support[question] = tuple(flags)
        if (first is not None and second is not None and
                first.choice in ASSERTIONS and second.choice in ASSERTIONS):
            if first.choice == second.choice:
                differs = first.citation != second.citation
            else:
                differs = _citation_domain(first.citation) != _citation_domain(second.citation)
            if differs:
                disagreements.append(question)

    complete = all(None not in both for both in choices.values())
    disagree = any(None not in both and both[0] != both[1] for both in choices.values())
    abstention = any(Choice.ABSTAIN in both for both in choices.values())
    opposed = _opposed_calls(case.key[1], answers[Question.CALL])
    overlapping = _overlapping_sites(answers[Question.CALL], answers[Question.OTHER])
    conflicts = (opposed, overlapping)
    indicators = {
        Indicator.AGREEMENT: False if disagree else True if complete else None,
        Indicator.CONFLICT: True if True in conflicts else None if None in conflicts else False,
        Indicator.ABSTENTION: True if abstention else False if complete else None,
    }
    unsubstantiated_agreements = []
    for indicator, question, choice in (
        (Indicator.CALL, Question.CALL, Choice.CALL),
        (Indicator.NO_CANDIDATE, Question.CALL, Choice.NO_CANDIDATE),
        (Indicator.OTHER, Question.OTHER, Choice.OTHER),
    ):
        # Opposed call choices already preclude matching on the call question.
        # Overlap can preclude corroboration even when answer choices match.
        indicators[indicator] = _corroborated(
            answers[question], choice, support[question], receipts[question],
            overlapping if choice in AFFIRMATIVE else False,
        )
        if choices[question] == (choice, choice) and indicators[indicator] is False:
            unsubstantiated_agreements.append(question)
    return PairReview(case, forms, tuple(checks.values()), tuple(unsupported),
                      tuple(disagreements), tuple(unsubstantiated_agreements), indicators)


@dataclass(frozen=True)
class OutcomeCounts:
    events: int
    nonevents: int
    unavailable: int
    sample_completions: tuple[int, int]
    population_estimate: Fraction | None
    population_limits: tuple[int, int] | None


@dataclass(frozen=True)
class CellReview:
    allocation: Allocation
    caller_counts: tuple[tuple[str, int], ...]
    original_combinations: tuple[tuple[tuple[str, ...], int], ...]
    form_states: dict[str, int]
    keys_with_missing_forms: int
    keys_with_unsupported_evidence: int
    outcomes: dict[Indicator, OutcomeCounts]


@dataclass(frozen=True)
class Report:
    pairs: tuple[PairReview, ...]
    cells: tuple[CellReview, ...]
    caller_counts: tuple[tuple[str, int], ...]


def _caller_counts(rows: Iterable[PairReview]) -> tuple[tuple[str, int], ...]:
    return tuple(sorted(Counter(row.case.key[0] for row in rows).items()))


def _original_combination(row: PairReview) -> tuple[str, ...]:
    return tuple(value for form in row.forms for value in (
        _form_state(form),
        _choice(_answer(form, Question.CALL)) or "unavailable",
        _choice(_answer(form, Question.OTHER)) or "unavailable",
    ))


def _summarize(
    allocation: Allocation, rows: list[PairReview], assume_fixed_independent: bool
) -> CellReview:
    population, sample = allocation.population, allocation.sample
    descriptive = allocation.cell.group == Group.EXCLUDED or not assume_fixed_independent
    outcomes = {}
    for indicator in Indicator:
        counts = Counter(row.indicators[indicator] for row in rows)
        events, missing = counts[True], counts[None]
        estimate = None
        limits = None
        if not descriptive and sample:
            if not missing:
                estimate = events * Fraction(population, sample)
            if sample < population:
                limits = completion_limits(population, sample, events, missing).population_limits
        outcomes[indicator] = OutcomeCounts(
            events, counts[False], missing, (events, events + missing), estimate, limits,
        )
    return CellReview(
        allocation, _caller_counts(rows),
        tuple(sorted(Counter(map(_original_combination, rows)).items())),
        dict(Counter(_form_state(form) for row in rows for form in row.forms)),
        sum(None in row.forms for row in rows),
        sum(bool(row.unsupported or row.evidence_disagreements or row.unsubstantiated_agreements)
            for row in rows),
        outcomes,
    )


def account(
    selection: Replay, forms: Iterable[Form], checks: Iterable[Check], *,
    assume_fixed_independent: bool = False,
) -> Report:
    """Account for forms against the trusted in-process result of replay()."""
    if type(assume_fixed_independent) is not bool:
        raise ValueError("assume_fixed_independent must be a boolean")
    expected = {case.key for case in selection.selected}
    originals = {}
    for form in forms:
        slot = (form.key, form.reviewer)
        if (form.key not in expected or type(form.reviewer) is not int or
                form.reviewer not in (1, 2) or slot in originals):
            raise ValueError("unexpected or duplicate original form")
        for question in Question:
            answer = _answer(form, question)
            if answer is not None and answer.choice not in CHOICES[question]:
                raise ValueError("invalid response for question")
            if answer is not None and answer.citation is not None:
                expected_type = Domain if answer.choice == Choice.NO_CANDIDATE else Site
                if answer.choice not in ASSERTIONS or not isinstance(answer.citation, expected_type):
                    raise ValueError("invalid citation for response")
        originals[slot] = form

    receipts = {}
    for check in checks:
        slot = (check.key, check.reviewer, check.question)
        form = originals.get(slot[:2])
        if (form is None or type(check.reviewer) is not int or not isinstance(check.question, Question)
                or _choice(_answer(form, check.question)) not in ASSERTIONS or slot in receipts
                or not check.identity or type(check.passed) is not bool):
            raise ValueError("unexpected or duplicate replay check")
        receipts[slot] = check

    by_cell: dict[Cell, list[PairReview]] = {row.cell: [] for row in selection.allocations}
    pairs = []
    for case in selection.selected:
        originals_for_case = (originals.get((case.key, 1)), originals.get((case.key, 2)))
        checks_for_case = {}
        for reviewer in (1, 2):
            for question in Question:
                check = receipts.get((case.key, reviewer, question))
                if check is not None:
                    checks_for_case[reviewer, question] = check
        review = _review_pair(case, originals_for_case, checks_for_case)
        pairs.append(review)
        by_cell[case.cell].append(review)

    if len(expected) != len(pairs) or any(
        row.sample != len(by_cell[row.cell]) for row in selection.allocations
    ):
        raise ValueError("selection does not match the cell denominators")
    cells = tuple(_summarize(row, by_cell[row.cell], assume_fixed_independent)
                  for row in selection.allocations)
    return Report(tuple(pairs), cells, _caller_counts(pairs))
