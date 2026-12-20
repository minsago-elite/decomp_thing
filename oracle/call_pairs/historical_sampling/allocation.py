"""Aggregate allocations and commitment-checked replay of authored priorities."""

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from fractions import Fraction
from hashlib import sha256
import json
import re


class CallerClass(StrEnum):
    NEITHER = "neither"
    OWNERSHIP = "ownership-only"
    TRAVERSAL = "traversal-only"
    BOTH = "both"
    NO_ROOT = "no-root"


class Group(StrEnum):
    OUTSIDE_RECOVERY = "machine-outside-recovery"
    MACHINE_UNKNOWN = "machine-with-historic-unknown"
    WITNESSED_KNOWN = "witnessed-known"
    UNWITNESSED_KNOWN = "unwitnessed-known"
    UNWITNESSED_UNKNOWN = "unwitnessed-unknown"
    EXCLUDED = "excluded"


EXCLUSIONS = (
    ("callee-oracle-excluded",),
    ("callee-outside-oracle",),
    ("caller-oracle-excluded",),
    ("caller-oracle-excluded", "callee-oracle-excluded"),
    ("caller-oracle-excluded", "callee-outside-oracle"),
    ("caller-outside-oracle",),
    ("caller-outside-oracle", "callee-outside-oracle"),
)


@dataclass(frozen=True)
class Cell:
    group: Group
    caller_class: CallerClass
    reasons: tuple[str, ...] = ()


CELLS = tuple(
    Cell(group, caller_class, reasons)
    for group in Group
    for reasons in (EXCLUSIONS if group == Group.EXCLUDED else ((),))
    for caller_class in CallerClass
)
CELL_SET = frozenset(CELLS)

# Aggregate-only inputs from the historical decision and design checks.
AGGREGATES = dict(zip(CELLS, (
    4, 0, 27, 0, 0,
    724, 0, 353, 0, 0,
    4548, 0, 761, 0, 0,
    0, 0, 227, 0, 0,
    36, 1, 244, 0, 0,
    5, 0, 28, 0, 0,
    1361, 1, 335, 0, 0,
    95, 0, 115, 0, 0,
    1, 0, 9, 0, 0,
    36, 0, 19, 0, 0,
    0, 0, 0, 0, 5,
    0, 0, 0, 0, 1,
), strict=True))


@dataclass(frozen=True)
class Allocation:
    cell: Cell
    population: int
    sample: int

    @property
    def inclusion_probability(self) -> Fraction | None:
        return Fraction(self.sample, self.population) if self.population else None

    @property
    def weight(self) -> Fraction | None:
        return Fraction(self.population, self.sample) if self.sample else None


def allocate(counts: dict[Cell, int]) -> tuple[Allocation, ...]:
    """Keep one entry for every cell, including all empty cells."""
    if counts.keys() != CELL_SET:
        raise ValueError("counts must cover exactly the full cell matrix")
    allocations = []
    for cell in CELLS:
        population = counts[cell]
        if type(population) is not int or population < 0:
            raise ValueError("cell population must be a nonnegative integer")
        if cell.group in (Group.OUTSIDE_RECOVERY, Group.MACHINE_UNKNOWN):
            sample = population
        else:
            cap = 8 if cell.group == Group.EXCLUDED else 64
            sample = min(population, cap)
        allocations.append(Allocation(cell, population, sample))
    return tuple(allocations)


Pair = tuple[str, str]
# Fixed-width authored endpoint identifiers preserve numeric order within each axis.
ENDPOINT = re.compile(r"s[0-9]{4}")


@dataclass(frozen=True)
class Case:
    key: Pair
    cell: Cell


@dataclass(frozen=True)
class Replay:
    allocations: tuple[Allocation, ...]
    selected: tuple[Case, ...]
    frame_sha256: str
    tape_sha256: str


def _canonical_frame(frame: tuple[Case, ...]) -> tuple[Case, ...]:
    callers = {}
    keys = set()
    for case in frame:
        if (type(case.key) is not tuple or len(case.key) != 2 or
                any(not isinstance(part, str) or not ENDPOINT.fullmatch(part)
                    for part in case.key)):
            raise ValueError("expected a directed pair of authored endpoint identifiers")
        if case.key in keys:
            raise ValueError("duplicate frame key")
        keys.add(case.key)
        if case.cell not in CELL_SET:
            raise ValueError("unknown frame cell")
        caller_class = case.cell.caller_class
        if callers.setdefault(case.key[0], caller_class) != caller_class:
            raise ValueError("inconsistent caller class")
    return tuple(sorted(frame, key=lambda case: case.key))


def _frame_digest(frame: tuple[Case, ...]) -> str:
    fields = [
        (case.key, case.cell.group, case.cell.caller_class, case.cell.reasons)
        for case in frame
    ]
    return sha256(json.dumps(fields, separators=(",", ":")).encode("ascii")).hexdigest()


def frame_digest(frame: tuple[Case, ...]) -> str:
    """Compute an identity for a separately verified authored frame."""
    return _frame_digest(_canonical_frame(frame))


def replay(
    frame: tuple[Case, ...],
    tape: tuple[tuple[Pair, bytes], ...],
    *,
    expected_frame_sha256: str,
    expected_tape_sha256: str,
) -> Replay:
    """Select the lowest supplied priority values per cell, without retries."""
    ordered = _canonical_frame(frame)
    if tuple(key for key, _ in tape) != tuple(case.key for case in ordered):
        raise ValueError("tape keys must match the complete frame in canonical order")
    priorities = tuple(priority for _, priority in tape)
    if any(type(priority) is not bytes or len(priority) != 16 for priority in priorities):
        raise ValueError("each priority must be exactly 16 bytes")
    if len(set(priorities)) != len(priorities):
        raise ValueError("tied priorities")

    frame_sha256 = _frame_digest(ordered)
    tape_sha256 = sha256(b"".join(priorities)).hexdigest()
    if frame_sha256 != expected_frame_sha256:
        raise ValueError("frame commitment mismatch")
    if tape_sha256 != expected_tape_sha256:
        raise ValueError("tape commitment mismatch")

    counts = dict.fromkeys(CELLS, 0)
    counts.update(Counter(case.cell for case in ordered))
    allocations = allocate(counts)
    remaining = {row.cell: row.sample for row in allocations}
    selected = []
    # Lexicographic order on equal-length unsigned big-endian bytes is numeric order.
    for priority, case in sorted(zip(priorities, ordered, strict=True), key=lambda row: row[0]):
        if remaining[case.cell]:
            selected.append(case)
            remaining[case.cell] -= 1
    return Replay(allocations, tuple(sorted(selected, key=lambda case: case.key)),
                  frame_sha256, tape_sha256)
