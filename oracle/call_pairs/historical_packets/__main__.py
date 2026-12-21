"""Offline entry point for the authored packet controls."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from .build_packets import build
from .common import EvidenceError, check, encode, load_source, read_json, validate_source
from .replay import replay
from .review import concordance, scripted_forms


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("demo", "verify"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--hidden", type=Path)
    parser.add_argument("--permute-hidden", action="store_true")
    args = parser.parse_args()
    if (args.command == "demo") != (args.hidden is not None) or (
            args.permute_hidden and args.command != "demo"):
        parser.error("--hidden is required for demo; --permute-hidden is only for demo")
    root = Path(__file__).resolve().parents[3]
    scratch = root / "build" / "tmp"
    output = args.output.resolve()
    if (root / "build" not in output.parents or output == scratch or scratch in output.parents
            or scratch.resolve() != scratch):
        parser.error("--output must be inside the repository's build directory, separate from build/tmp")

    try:
        source = load_source(args.source, args.source_sha256)
        validate_source(source)
        if args.command == "demo":
            public, restricted = build(source, args.source_sha256)
            hidden = read_json(args.hidden)
            keys = sorted(case["id"] for case in source["cases"])
            check(sorted(hidden), keys, "hidden fixture membership mismatch")
            if args.permute_hidden:
                hidden = {key: hidden[other] for key, other in zip(keys, reversed(keys), strict=True)}
        else:
            public = read_json(output / "packets.json")
            restricted = read_json(output / "routing.json")

        scratch.mkdir(parents=True, exist_ok=True)
        audit = replay(source, args.source_sha256, public, restricted, scratch)
        forms = concordance(audit, scripted_forms(audit))
        if args.command == "demo":
            output.mkdir(parents=True, exist_ok=False)
            for name, doc in (("packets", public), ("routing", restricted), ("hidden", hidden),
                              ("audit", audit), ("concordance", forms)):
                (output / f"{name}.json").write_bytes(encode(doc))
        else:
            check(read_json(output / "audit.json"), audit, "stale or altered audit report")
            check(read_json(output / "concordance.json"), forms, "altered concordance report")
        sys.stdout.buffer.write(encode({
            "identities": audit["identities"],
            "packetsSha256": audit["packetsSha256"],
            "crosswalkSha256": audit["crosswalkSha256"],
            "caseCount": len(audit["cases"]),
            "formCount": sum(map(len, public["reviewers"].values())),
            "withheldCount": sum(row["state"] == "withheld" for row in audit["cases"].values()),
        }))
        return 0
    except (EvidenceError, OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"authored packet check failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
