"""Independent offline check of the deterministic authored report."""

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DATA = ROOT / "benchmarks/call-pairs/development/assignment-controls"
REVISION = "22733cafcf563bec93ad347a1f2793a07da3c49a"
VERSION = "call-pair-corpus-v1"
GENESIS = 1692803367
CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
LANGUAGES = ("C", "C++")


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def bytes_of(value):
    raw = base64.b64decode(value, validate=True)
    assert base64.b64encode(raw).decode() == value
    return raw


def parse_exact(raw):
    value = json.loads(raw)
    assert canonical(value) == raw
    return value


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def frame(*fields):
    return b"".join(struct.pack(">Q", len(field)) + field for field in fields)


def digest_fields(*fields):
    return sha(frame(*fields))


def entry_id(member):
    return frame(*(member[key].encode() for key in ("name", "version", "descriptor")))


def family_records(groups):
    families, observed = [], set()
    for group in groups:
        members = sorted(group["members"], key=lambda m: (m["name"].encode(), m["version"].encode(), m["descriptor"].encode()))
        ids = [entry_id(member) for member in members]
        assert members and len(set(ids)) == len(ids) and not observed.intersection(ids)
        observed.update(ids)
        families.append({
            "id": digest_fields(b"family-v1", *sorted(ids)),
            "language": group["language"],
            "members": members,
            "representative": ids[0].hex(),
        })
    return sorted(families, key=lambda f: f["id"])


def seed_for(phase, digest, mock):
    return digest_fields(VERSION.encode(), phase.encode(), bytes.fromhex(digest), bytes.fromhex(mock))


def ranks(pairs, seed):
    result = {}
    for language in LANGUAGES:
        scores = [
            (digest_fields(b"rank-v1", bytes.fromhex(seed), language.encode(), identity), identity.hex())
            for identity, lang in pairs if lang == language
        ]
        result[language] = [{"id": identity, "rank": rank} for rank, identity in sorted(scores)]
    return result


def audit_receipts(record, phase, prior):
    assert record["phase"] == phase
    raw = bytes_of(record["evidence"])
    event = parse_exact(raw)
    out = record["outcome"]
    assert out["status"] == "simulated-consumed"
    files = {path: bytes_of(body) for path, body in event["files"].items()}
    expected_paths = {phase + "/policy.json", phase + ("/entries.json" if phase == "screen" else "/families.json")}
    assert set(files) == expected_paths
    manifest = canonical({
        "version": VERSION, "registration": REVISION, "phase": phase, "prior": prior,
        "ledger": [{"path": path, "bytes": len(files[path]), "sha256": sha(files[path])}
                   for path in sorted(files, key=lambda path: path.encode())],
    })
    assert bytes_of(event["manifest"]) == manifest
    digest = sha(manifest)
    assert out["manifestSha256"] == digest

    first, advance, witness, response = (event[key] for key in ("original", "advance", "witness", "response"))
    context = {"repository": "fixture-owner/assignment-controls", "repositoryId": "9100", "issue": 1}
    assert event["current"] == [first]
    assert first["context"] == advance["context"] == witness["context"] == context
    assert first["commentId"] == witness["commentId"] == out["commentId"]
    assert advance["commentId"] == out["advanceId"] != out["commentId"]
    assert first["public"] and advance["public"]
    assert first["author"] == advance["author"] == "fixture-publisher"
    assert witness["kind"] == "authored-witness" and witness["witnessId"] == "fixture-independent-witness"
    assert witness["originalReceiptSha256"] == sha(canonical(first))
    assert bytes_of(first["body"]) == canonical({
        "kind": "authored-first-comment", "phase": phase, "manifestSha256": digest, "registration": REVISION,
    })

    # Check the defining adjacent-round inequalities independently of the ceiling implementation.
    round_number = response["round"]
    scheduled = GENESIS + 3 * (round_number - 1)
    deadline = scheduled + 7 * 24 * 3600
    created = first["createdAt"]
    assert scheduled - 3 < created + 24 * 3600 <= scheduled
    assert created == first["updatedAt"]
    assert created <= witness["observedAt"] < scheduled
    assert created <= advance["createdAt"] == advance["updatedAt"] < scheduled
    assert scheduled <= response["observedAt"] == out["responseObservedAt"] <= deadline
    assert out["schedule"] == {"round": round_number, "scheduledAt": scheduled, "deadline": deadline}
    assert bytes_of(advance["body"]) == canonical({
        "kind": "authored-advance-record", "phase": phase, "commentId": first["commentId"], "manifestSha256": digest,
        "registration": REVISION, "chainHash": CHAIN_HASH, "round": round_number, "scheduledAt": scheduled,
    })
    assert response["kind"] == "simulated-verified" and response["chainHash"] == CHAIN_HASH
    prior.append({"phase": phase, "commentId": first["commentId"], "manifestSha256": digest,
                  "round": round_number, "attemptSha256": sha(raw)})
    assert out["plan"]["seed"] == seed_for(phase, digest, response["randomness"])
    return event, {path: parse_exact(contents) for path, contents in files.items()}


def audit_order(history):
    prior, comments, last_response = [], set(), 0
    for phase, record in zip(("screen", "pilot", "holdout"), history[:3], strict=True):
        event, files = audit_receipts(record, phase, prior)
        report = record["outcome"]["plan"]
        for comment in event["original"], event["advance"]:
            assert comment["commentId"] not in comments
            comments.add(comment["commentId"])
        assert event["original"]["createdAt"] >= last_response
        last_response = event["response"]["observedAt"]
        if phase == "screen":
            entries = files["screen/entries.json"]
            pairs = [(entry_id(entry), entry["language"]) for entry in entries]
            assert len(pairs) == len({identity for identity, _ in pairs}) == 196
            independent = ranks(pairs, report["seed"])
            rejected = {row["id"]: row["reason"] for row in event["screenRejections"]}
            admitted, seen_rejections = set(), set()
            for rows in independent.values():
                assert len(rows) == 98
                for index, row in enumerate(rows, 1):
                    identity = row["id"]
                    assert identity not in rejected or index <= 96
                    if identity in rejected:
                        outcome = "rejected"
                        seen_rejections.add(identity)
                    elif index <= 96:
                        outcome = "admitted"
                        admitted.add(identity)
                    else:
                        outcome = "outside-cap"
                    row.update(slot=index if index <= 96 else None, outcome=outcome, reason=rejected.get(identity))
            assert len(admitted) == 190 and len(seen_rejections) == len(rejected) == 2
        else:
            groups = family_records(files[phase + "/families.json"])
            assert report["families"] == groups
            independent = ranks([(bytes.fromhex(group["id"]), group["language"]) for group in groups], report["seed"])
            take = 2 if phase == "pilot" else 16
            assert all(len(rows) == (19 if phase == "pilot" else 17) for rows in independent.values())
            selected = {lang: [row["id"] for row in rows[:take]] for lang, rows in independent.items()}
            assert report["selected"] == selected
            if phase == "pilot":
                assert all(entry_id(member).hex() in admitted for group in groups for member in group["members"])
                pilot = set(sum(selected.values(), []))
                remaining = [group for group in groups if group["id"] not in pilot]
                exposed = {entry_id(member) for group in groups if group["id"] in pilot for member in group["members"]}
            else:
                assert groups == remaining
                assert not exposed.intersection(entry_id(member) for group in groups for member in group["members"])
        assert report["ranked"] == independent
    assert len({row["manifestSha256"] for row in prior}) == len({row["round"] for row in prior}) == 3
    assert history[3]["evidence"] == history[2]["evidence"]
    assert history[3]["outcome"] == {"status": "rejected", "reason": "phase-already-terminal"}


def audit_examples(report):
    example = report["fixedExample"]
    raw = (DATA / "quicknet-round-42.json").read_bytes()
    assert example["kind"] == "verified-published-documentation-example"
    assert bytes_of(example["originalBase64"]) == raw and example["pins"]["exampleSha256"] == sha(raw)
    assert example["pins"]["chainSha256"] == sha((DATA / "quicknet-chain.json").read_bytes())
    assert json.loads(raw) == {"round": 42, "signature": example["signature"]}
    assert example["round"] == 42 and example["requests"] == 1 and example["chainHash"] == CHAIN_HASH
    assert example["randomness"] == sha(bytes.fromhex(example["signature"]))
    assert example["randomness"] == "8ada64bae5c6c0f5540a6a13af56e663240edfbd2c76ac6a8f27671eb7259ce3"

    groups = []
    for names in (("a1", "a2"), ("b1",), ("c1",)):
        groups.append({"language": "C", "members": [
            {"name": name, "version": "1.0", "descriptor": "0" * 64} for name in names
        ]})
    identities = [family_records([group])[0]["id"] for group in groups]
    labels = dict(zip(identities, "ABC", strict=True))
    seed = seed_for("pilot", "00" * 32, "01" * 32)
    assert seed == "70865e8f8a13981cd9f25896e3f0ae3e99eccb2441d69523d71c39b4f3b32394"
    ranked = ranks([(bytes.fromhex(identity), "C") for identity in identities], seed)["C"]
    expected = [dict(row, label=labels[row["id"]]) for row in ranked]
    assert report["orderingExample"]["seed"] == seed and report["orderingExample"]["ranked"] == expected
    assert [(r["label"], r["rank"][:8]) for r in expected] == [("B", "69043635"), ("A", "88ecbd78"), ("C", "d5550958")]


def audit_failures(histories):
    expected_reasons = {
        "abandoned-phase": "abandoned-assignment", "altered-manifest": "manifest-mismatch",
        "conflicting-first-comments": "conflicting-comments", "deleted-first-comment": "deleted-comment",
        "invalid-evidence": "invalid-response", "late-advance": "advance-outside-window",
        "late-response": "verification-deadline-missed", "missing-witness": "missing-witness",
        "unavailable-evidence": "response-unavailable", "wrong-round": "wrong-round",
    }
    assert set(histories) == set(expected_reasons) | {"round-reuse"}
    for name, reason in expected_reasons.items():
        first, retry = histories[name]
        assert first["evidence"] != retry["evidence"]
        assert first["phase"] == retry["phase"] == "screen"
        assert first["outcome"] == {"status": "rejected", "reason": reason}
        assert retry["outcome"] == {"status": "rejected", "reason": "phase-already-terminal"}
    first, reused = histories["round-reuse"]
    assert first["outcome"]["status"] == "simulated-consumed" and reused["phase"] == "pilot"
    attempt = parse_exact(bytes_of(reused["evidence"]))
    assert attempt["response"]["round"] == first["outcome"]["schedule"]["round"]
    assert reused["outcome"] == {"status": "rejected", "reason": "round-already-used"}


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("Usage: python3 -B audit-report.py build/<directory>/report.json")
    raw = Path(sys.argv[1]).read_bytes()
    report = parse_exact(raw)
    assert report["kind"] == "offline-authored-assignment-controls"
    assert len(report["successfulHistory"]) == 4
    audit_examples(report)
    audit_order(report["successfulHistory"])
    audit_failures(report["failureHistories"])
    print("Verified authored bytes, schedule, membership, order and retained outcomes. SHA-256 " + sha(raw))
