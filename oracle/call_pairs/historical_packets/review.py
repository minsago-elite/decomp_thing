"""Scripted forms and concordance for development controls."""

from __future__ import annotations

from pathlib import Path

from .common import ANSWER_KEYS, REVIEWERS, check, encode, file_sha256, scope_identity


def _observed(evidence: object) -> dict:
    return {"state": "observed", "evidence": evidence}


def _abstain() -> dict:
    return {"state": "abstain", "reason": "insufficient evidence for this question"}


def _search(ranges: list, windows: list) -> dict:
    return {"ranges": ranges, "windows": windows,
            "examinedStarts": sum(hi - lo for lo, hi in ranges)}


def scripted_forms(report: dict) -> dict:
    """Materialize hand-specified citations under the appropriate form IDs."""
    repeated = {
        "call": _observed([[0, "e8fb0f0000", 4096], [5, "e8f60f0000", 4096]]),
        "otherTransfer": _observed([[10, "e9f10f0000", 4096]]),
    }
    negative = {
        "noCandidate": _observed(_search([[0, 8]], [[0, "e8fc0d0000", 3585, "instruction-start"]])),
    }
    jump = {"otherTransfer": _observed([[0, "e9fb030000", 1024]]),
            "noCandidate": _observed(_search([[0, 6]], []))}
    scripts = {
        "inline-repeat": (repeated, repeated),
        "genuine-negative": (negative, negative),
        "jump-only": (jump, jump),
        "split": ({"call": _observed([[128, "e87b0e0000", 3840]])},
                  {"noCandidate": _observed(_search([[0, 2]], []))}),
        "embedded": ({"call": _observed([[1, "e8fa0c0000", 3328]])}, {}),
        "endpoints-alone": ({}, None),
        "return-boundary": ({"call": _observed([[0, "e8fb060000", 1792]])},
                            {"call": _observed([[5, "c3", 1792]])}),
        "backward-call": ({"call": _observed([[0, "e8fbfeffff", -256]])},
                          {"noCandidate": _observed(_search([[0, 6]], []))}),
    }
    image = report["identities"]["link"]["imageSha256"]
    forms = {}
    for case, row in report["cases"].items():
        for reviewer, script in zip(REVIEWERS, scripts.get(case, ({}, {})), strict=True):
            key = row["forms"][reviewer]
            if script is None or row["state"] == "withheld":
                forms[key] = None
                continue
            scope = row["scopeSha256"]
            if (case, reviewer) == ("split", "b"):
                scope = scope_identity(image, [[0x1100, 0x1102]])
            forms[key] = {
                "formId": key, "scopeSha256": scope,
                "answers": {question: script.get(question, _abstain()) for question in ANSWER_KEYS},
            }
    return forms


def _status(form: dict | None, row: dict, question: str) -> str:
    if form is None:
        return "missing"
    answer = form["answers"][question]
    if answer["state"] == "abstain":
        return "abstaining"
    if form["scopeSha256"] != row["scopeSha256"] or row["state"] == "withheld":
        return "unsupported"
    evidence = answer["evidence"]
    observed = row["observations"][question]
    if question == "noCandidate":
        verified_search = {key: value for key, value in row["search"].items() if key != "blockingReasons"}
        supported = observed and encode(evidence) == encode(verified_search)
    elif isinstance(evidence, list):
        citations = [encode(site) for site in evidence]
        allowed = {encode(site) for site in observed}
        supported = bool(citations) and len(citations) == len(set(citations)) and set(citations) <= allowed
    else:
        supported = False
    return "supported" if supported else "unsupported"


def _asserts(form: dict | None, question: str) -> bool:
    return form is not None and form["answers"][question]["state"] == "observed"


def concordance(report: dict, forms: dict) -> dict:
    """Retain original synthetic responses and corroborate matching citations."""
    check(sorted(forms), sorted(key for row in report["cases"].values() for key in row["forms"].values()),
          "response membership mismatch")
    cases = {}
    counts = {question: {} for question in ANSWER_KEYS}
    for case, row in report["cases"].items():
        left, right = (forms[row["forms"][reviewer]] for reviewer in REVIEWERS)
        for reviewer, form in zip(REVIEWERS, (left, right), strict=True):
            if form is not None:
                check(form["formId"], row["forms"][reviewer], "response form ID mismatch")
        scope_conflict = bool(left and right and left["scopeSha256"] != right["scopeSha256"])
        call_absence_conflict = any(
            _asserts(a, "call") and _asserts(b, "noCandidate") and a["scopeSha256"] == b["scopeSha256"]
            for a in (left, right) for b in (left, right)
        )
        questions = {}
        for question in ANSWER_KEYS:
            pair = [_status(form, row, question) for form in (left, right)]
            result = "unresolved"
            if scope_conflict or (call_absence_conflict and question in ("call", "noCandidate")):
                result = "discordant"
            elif _asserts(left, question) and _asserts(right, question):
                a, b = (form["answers"][question]["evidence"] for form in (left, right))
                if question != "noCandidate" and isinstance(a, list) and isinstance(b, list):
                    a, b = (sorted(items, key=encode) for items in (a, b))
                if encode(a) != encode(b):
                    result = "discordant"
                elif pair == ["supported", "supported"]:
                    result = "corroborated"
            key = "/".join([*pair, result])
            counts[question][key] = counts[question].get(key, 0) + 1
            questions[question] = {"formStates": pair, "result": result}
        cases[case] = {"scopeConflict": scope_conflict,
                       "callAbsenceConflict": call_absence_conflict, "questions": questions}
    return {"cases": cases, "originalForms": forms, "questionCounts": counts,
            "responseControlSha256": file_sha256(Path(__file__))}
