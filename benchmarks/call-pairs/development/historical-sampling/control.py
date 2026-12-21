#!/usr/bin/env python3
"""Run the authored aggregate, replay or input mutation controls."""

import argparse
from dataclasses import fields, replace
from fractions import Fraction
import json

from oracle.call_pairs.historical_sampling.allocation import (
    AGGREGATES, EXCLUSIONS, Allocation, CallerClass, Case, Cell, Group, allocate, replay,
)
from oracle.call_pairs.historical_sampling.limits import completion_limits, inclusive_limits
from oracle.call_pairs.historical_sampling.responses import (
    Answer, Check, Choice, Domain, Form, Question, Site, account,
)


# Ordered endpoint tokens and literal ranks are authored. The ranks are
# encoded as 16-byte big-endian values for the replay interface.
KEY_BLOCKS = (
    ("s0001", range(100, 166), Cell(Group.WITNESSED_KNOWN, CallerClass.NEITHER)),
    ("s0001", range(200, 203), Cell(Group.OUTSIDE_RECOVERY, CallerClass.NEITHER)),
    ("s0002", range(210, 211), Cell(Group.MACHINE_UNKNOWN, CallerClass.BOTH)),
    ("s0003", range(300, 309), Cell(Group.EXCLUDED, CallerClass.OWNERSHIP, EXCLUSIONS[0])),
    ("s0004", range(400, 401), Cell(Group.EXCLUDED, CallerClass.NO_ROOT, EXCLUSIONS[-1])),
)
RANKS = (
    11, 2, 7, 4, 5, 6, 3, 8, 9, 10, 1, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
    99, 100,
    85, 84, 83,
    82,
    73, 74, 75, 76, 77, 78, 79, 80, 81,
    101,
)
FRAME = tuple(Case((caller, f"s{target:04d}"), cell)
              for caller, targets, cell in KEY_BLOCKS for target in targets)
TAPE = tuple((case.key, rank.to_bytes(16, "big"))
             for case, rank in zip(FRAME, RANKS, strict=True))
COMMITMENTS = {
    "expected_frame_sha256": "7b01629461f27e7ab2c5bca686ea5616d936eae7446dbcd81d2f66c4be6ed2ce",
    "expected_tape_sha256": "471c664494fda40e0de2bf5a9cdb2a9dfb4bea369d48ac65504b62d214ac9e91",
}


def original_forms() -> tuple[tuple[Form, ...], tuple[Check, ...]]:
    domain = Domain("authored-image", ((0, 32),))
    wider = Domain("authored-image", ((0, 32), (40, 45)))
    abstain = Answer(Choice.ABSTAIN)
    no_other = Answer(Choice.NO_OTHER_REPORTED)
    forms = []
    checks = []
    # Define form availability independently of playback. The fixture authors
    # left both forms unavailable for s0105 and reviewer two unavailable for s0104.
    omitted_keys = {("s0001", "s0164"), ("s0001", "s0165"), ("s0003", "s0308")}
    for case in FRAME:
        if case.key in omitted_keys:
            continue
        caller, callee = case.key
        for reviewer in (1, 2):
            if callee == "s0105" or (callee == "s0104" and reviewer == 2):
                continue
            call = abstain
            other = no_other
            compromise = None
            if (callee in {"s0100", "s0107", "s0108", "s0109"} or
                    (callee == "s0103" and reviewer == 1)):
                offset = 5 if callee == "s0108" and reviewer == 2 else 3
                call = Answer(Choice.CALL, Site(domain, offset, b"abc", callee))
            if callee in {"s0101", "s0102"} or (callee == "s0103" and reviewer == 2):
                citation = wider if callee == "s0102" and reviewer == 2 else domain
                call = Answer(Choice.NO_CANDIDATE, citation)
            if callee == "s0100":
                other = Answer(Choice.OTHER, Site(domain, 14, b"de", callee))
            if callee == "s0104":
                other = None
            if callee == "s0106" and reviewer == 2:
                compromise = "authored exposure"
            forms.append(Form(case.key, reviewer, call, other, compromise))
            for question, answer in ((Question.CALL, call), (Question.OTHER, other)):
                if answer is not None and answer.citation is not None:
                    checks.append(Check(
                        case.key, reviewer, question, answer.choice, answer.citation,
                        f"{caller}-{callee}-reviewer-{reviewer}-{question}",
                        passed=callee != "s0107",
                    ))
    return tuple(forms), tuple(checks)


def replay_control() -> dict:
    selection = replay(FRAME, TAPE, **COMMITMENTS)
    forms, checks = original_forms()
    descriptive = account(selection, forms, checks)
    conditional = account(selection, forms, checks, assume_fixed_independent=True)
    repeated = sum(count > 1 for _, count in descriptive.caller_counts)
    return {
        "frame_sha256": selection.frame_sha256,
        "tape_sha256": selection.tape_sha256,
        "membership": tuple(case.key for case in selection.selected),
        "authored_evidence_identities": tuple(check.identity for row in descriptive.pairs
                                            for check in row.checks),
        "caller_counts": descriptive.caller_counts,
        "repeated_callers": repeated,
        "responses": descriptive.pairs,
        "descriptive_cells": descriptive.cells,
        "conditional_cells": conditional.cells,
        "hypothetical_limit": completion_limits(4548, 64, 58, 4),
        "hypothetical_completions": {x: inclusive_limits(4548, 64, x) for x in range(58, 63)},
    }


def mutation_controls() -> dict[str, str]:
    replacement = replace(FRAME[-1], key=(FRAME[-1].key[0], "s0401"))
    controls = {
        "omitted tape key": (FRAME, TAPE[:-1], "canonical order"),
        "reordered tape": (FRAME, TAPE[::-1], "canonical order"),
        "wrong priority length": (FRAME, ((TAPE[0][0], b"short"), *TAPE[1:]), "16 bytes"),
        "duplicate priority": (FRAME, (*TAPE[:-1], (TAPE[-1][0], TAPE[0][1])), "tied"),
        "duplicate frame key": ((*FRAME[:-1], FRAME[0]), TAPE, "duplicate frame key"),
        "coordinated removal": (FRAME[:-1], TAPE[:-1], "frame commitment"),
        "coordinated substitution": ((*FRAME[:-1], replacement),
                                     (*TAPE[:-1], (replacement.key, TAPE[-1][1])), "frame commitment"),
        "priority byte change": (FRAME, ((TAPE[0][0], b"\xff" * 16), *TAPE[1:]), "tape commitment"),
    }
    failures = {}
    for name, (frame, tape, expected_error) in controls.items():
        try:
            replay(frame, tape, **COMMITMENTS)
        except ValueError as exc:
            if expected_error not in str(exc):
                raise
            failures[name] = str(exc)
        else:
            raise RuntimeError(f"accepted mutation: {name}")
    return failures


def render(value):
    if isinstance(value, Fraction):
        return [value.numerator, value.denominator]
    if isinstance(value, bytes):
        return value.hex()
    result = {field.name: getattr(value, field.name) for field in fields(value)}
    if isinstance(value, Allocation):
        result.update(inclusion_probability=value.inclusion_probability, weight=value.weight)
    if isinstance(value, Domain):
        result["digest"] = value.digest
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", choices=("aggregate", "replay", "mutations"))
    control = parser.parse_args().control
    if control == "aggregate":
        result = allocate(AGGREGATES)
    elif control == "mutations":
        result = mutation_controls()
    else:
        result = replay_control()
    print(json.dumps(result, default=render, sort_keys=True, separators=(",", ":")))
