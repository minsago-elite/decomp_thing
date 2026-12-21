"""Independent Cartesian reconstruction of candidate edges and obligations.

Both implementations use the policy's encoding and native record vocabulary.
This traversal does not consume the producer's graph, groups or dispositions.
"""

from collections import Counter
from itertools import product

from .canonical import commitment, off, require, rid

_CALLS = ("ordinary-direct-call", "other-call", "indirect-call")
_FIELDS = ("instruction", "return")


def _addresses(role, row):
    result = {}
    for kind in _FIELDS:
        coordinate = row[kind]
        if role == "dwarf" and coordinate and coordinate["decodedKind"] == "address":
            result[kind] = int(coordinate["decoded"], 16)
        if role == "machine" and coordinate and coordinate["space"] == "elf-va":
            result[kind] = int(coordinate["offset"], 16)
    return result


def _conflicting(raw_pairs):
    incompatible = set()
    for i, (owner, a, b, refs) in enumerate(raw_pairs):
        for peer, c, d, others in raw_pairs[:i]:
            if owner == peer and ((a == c and b != d) or (b == d and a != c)):
                incompatible.update(refs)
                incompatible.update(others)
    return incompatible


def reconstruct(subject, typed, machine, facts, *, base=0, covered):
    complete = bool(typed and machine and typed["status"] == machine["status"] == "complete")
    observations = {(role, row["id"]): row
                    for role, census in (("dwarf", typed), ("machine", machine))
                    if census is not None for row in census["records"]}
    require(len(observations) == sum(len(census["records"]) for census in (typed, machine) if census is not None)
            and all(ref[1] == rid(row["locator"]) for ref, row in observations.items()), "duplicate-record")
    coordinates = {ref: _addresses(ref[0], row) for ref, row in observations.items()}
    def owner(ref):
        return facts[ref[1]].owner

    def possible(left, right):
        return owner(left) == owner(right) or None in (owner(left), owner(right))

    dwarf_refs = [ref for ref in observations if ref[0] == "dwarf"]
    machine_refs = [ref for ref in observations if ref[0] == "machine"]
    hits = {}
    for left, right in product(dwarf_refs, machine_refs):
        if possible(left, right):
            agreeing = {field for field, va in coordinates[left].items() if coordinates[right].get(field) == va}
            if agreeing:
                hits[left, right] = agreeing

    degrees = Counter(ref for edge in hits for ref in edge)
    evidence = {}
    raw_pairs = [(owner(ref), values["instruction"], values["return"], (ref,))
                 for ref in dwarf_refs if owner(ref) is not None and
                 len(values := coordinates[ref]) == 2 and min(values.values()) >= base]
    for left, right in hits:
        kinds = set()
        for ref in left, right:
            if degrees[ref] > 1:
                kinds.update(kind for pair, matches in hits.items() if ref in pair for kind in matches)
        for field, va in coordinates[right].items():
            if owner(right) is not None and any(ref != right and owner(ref) == owner(right)
                    and coordinates[ref].get(field) == va for ref in machine_refs):
                kinds.add(field)
        reasons = (set(observations[left]["reasonCodes"]) | set(observations[right]["reasonCodes"])
                   | {"ambiguous-" + kind for kind in kinds})
        typed_proof, machine_proof = facts[left[1]], facts[right[1]]
        values = coordinates[right]
        if not reasons:
            if (typed_proof.owner != machine_proof.owner or machine_proof.owner is None
                    or machine_proof.symbol is None):
                reasons.add("wrong-parent")
            else:
                if any(values.get(kind) != va for kind, va in coordinates[left].items()):
                    reasons.add("coordinate-conflict")
                if (typed_proof.target is not None and machine_proof.target is not None
                        and typed_proof.target != machine_proof.target):
                    reasons.add("target-mismatch")
                require(len(values) == 2 and machine_proof.target is not None or reasons, "incomplete checked edge")
        if not complete:
            reasons.add("dependency-unavailable")
        evidence[left, right] = reasons
        if not reasons:
            raw_pairs.append((owner(right), values["instruction"], values["return"], (left, right)))
    conflicts = _conflicting(raw_pairs)

    associations = []
    components = []
    incident = {ref: set(observations[ref]["reasonCodes"]) for ref in observations}
    paired = set()
    for left, right in sorted(hits):
        reasons = evidence[left, right]
        conflict = left in conflicts or right in conflicts
        if conflict:
            reasons.add("coordinate-conflict")
        for ref in (left, right):
            incident[ref].update(reasons)
        proof = facts[right[1]]
        supported = not reasons
        if supported:
            paired.update((left, right))
            components.append(("supported", (left, right), set()))
        associations.append({
            "dwarf": left[1], "machine": right[1], "owner": proof.symbol if supported else None,
            "instructionRva": off(coordinates[right]["instruction"] - base) if supported else None,
            "returnRva": off(coordinates[right]["return"] - base) if supported else None,
            "targetRva": off(proof.target - base) if supported else None,
            "status": "conflict" if conflict else "supported" if supported else "unproved",
            "reasons": sorted(reasons), "evidence": sorted(set(facts[left[1]].evidence + proof.evidence)),
        })
    for ref, row in observations.items():
        if ref in paired:
            continue
        role = ref[0]
        reasons = incident[ref]
        typed_row = role == "dwarf"
        call = not typed_row and row["kind"] in _CALLS
        obligation = typed_row or call or row["kind"] == "possible-transfer"
        if ref in conflicts:
            reasons.add("coordinate-conflict")
        proof = facts[ref[1]]
        if degrees[ref] == 0 and (typed_row or call):
            if not complete:
                reasons.add("dependency-unavailable")
            elif proof.named and coordinates[ref]:
                if typed_row and not row["reasonCodes"]:
                    reasons.add("missing-machine-record" if covered(row, proof) else "coverage-gap")
                if call:
                    unresolved = any(
                        observations[peer][kind] is not None
                        and observations[peer][kind]["decodedKind"] != "address"
                        for peer in dwarf_refs if possible(peer, ref) for kind in coordinates[ref]
                    )
                    reasons.add("coverage-gap" if unresolved else "missing-typed-record")
        components.append(("unresolved" if obligation else "census-only", (ref,), reasons))

    groups, dispositions = [], []
    for kind, refs, reasons in components:
        members = [list(ref) for ref in sorted(refs)]
        key = "site-" + commitment(["group-v1", subject, members])
        groups.append({"id": key, "kind": kind, "members": members, "reasons": sorted(reasons)})
        dispositions.extend({"raw": ref, "group": key,
                             "kind": ("normalized" if ref[0] == "dwarf" else "deduplicated")
                             if kind == "supported" else kind, "reasons": sorted(reasons)} for ref in members)
    require(len(dispositions) == len(observations), "undisposed-record")
    return associations, sorted(groups, key=lambda row: row["id"]), sorted(dispositions, key=lambda row: row["raw"])
