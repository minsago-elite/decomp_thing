"""Exact inclusive finite-population limits for the authored controls."""

from dataclasses import dataclass
from math import comb


TAIL_DENOMINATOR = 960  # Bonferroni: 2 tails × 4 cells × 6 indicators / 0.05.


def _validate(population: int, sample: int, events: int) -> None:
    if (any(type(count) is not int for count in (population, sample, events)) or
            not 0 <= events <= sample <= population):
        raise ValueError("require integer counts with 0 <= events <= sample <= population")


def _first_true(lo: int, hi: int, predicate) -> int:
    while lo < hi:
        mid = (lo + hi) // 2
        if predicate(mid):
            hi = mid
        else:
            lo = mid + 1
    return lo


def inclusive_limits(population: int, sample: int, events: int) -> tuple[int, int]:
    """Invert both hypergeometric tails at exactly 1/960 for a completed count."""
    _validate(population, sample, events)
    denominator = comb(population, sample)
    lower = _lower_limit(population, sample, events, denominator)
    # Swap events and nonevents to turn the lower tail into an upper tail.
    upper = population - _lower_limit(population, sample, sample - events, denominator)
    return lower, upper


def _lower_limit(population: int, sample: int, events: int, denominator: int) -> int:
    def upper_tail_passes(total: int) -> bool:
        start = max(events, sample - (population - total))
        stop = min(sample, total)
        numerator = sum(comb(total, count) * comb(population - total, sample - count)
                        for count in range(start, stop + 1))
        return TAIL_DENOMINATOR * numerator >= denominator

    # Beyond these search bounds the observation is impossible. Coupling
    # samples by subset shows that the upper tail is monotone in total.
    return _first_true(events, population - sample + events, upper_tail_passes)


@dataclass(frozen=True)
class CompletionLimits:
    sample_counts: tuple[int, int]
    population_limits: tuple[int, int]


def completion_limits(population: int, sample: int, events: int, missing: int) -> CompletionLimits:
    """Envelope the limits for every possible completion of missing outcomes."""
    _validate(population, sample, events)
    if type(missing) is not int or not 0 <= missing <= sample - events:
        raise ValueError("invalid missing indicator count")
    minimum = population
    maximum = 0
    for completed in range(events, events + missing + 1):
        lower, upper = inclusive_limits(population, sample, completed)
        minimum = min(minimum, lower)
        maximum = max(maximum, upper)
    return CompletionLimits((events, events + missing), (minimum, maximum))
