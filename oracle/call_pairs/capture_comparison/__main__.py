"""Run the frozen capture matrix and replay the retained comparisons offline."""

import argparse
import os
import platform
import resource
import sys
import time

from oracle.call_pairs.compiler_controls.__main__ import call_cells
from oracle.call_pairs.compiler_controls.capture import file_identity, registered_control, utc_now
from oracle.call_pairs.toolchain.__main__ import (
    _BUILD, check_root, read_registration, separate, write_new,
)
from oracle.call_pairs.toolchain.metadata import VerificationError, require
from .collection import collect
from .original import evidence_path, verify_original
from .plan import VARIANTS, recipe


def argument_path(value):
    try:
        return evidence_path(value)
    except (VerificationError, OSError, ValueError) as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "audit"))
    for key in ("original", "manifest", "matrix", "measured_root", "measured_receipt",
                "repeat_root", "repeat_receipt"):
        parser.add_argument(key, type=argument_path)
    parser.add_argument("--inspection", type=argument_path)
    parser.add_argument("--historical-matrix-sha256", metavar="SHA256",
                        help="audit a pre-#2157 matrix with its independently recorded canonical "
                             "inventory SHA-256")
    args = parser.parse_args()
    started = time.monotonic()
    try:
        require(args.action == "audit" or args.historical_matrix_sha256 is None,
                "--historical-matrix-sha256 requires audit")
        require(platform.system() == "Linux" and platform.machine() == "x86_64",
                "the frozen controls require Linux x86-64")
        os.umask(0o077)
        expected, pin, lock = read_registration()
        control = registered_control(pin)
        paths = [args.original, args.manifest, args.matrix, args.measured_root, args.measured_receipt,
                 args.repeat_root, args.repeat_receipt, _BUILD / "call-pair-toolchain-tmp"]
        if args.inspection is not None:
            paths.append(args.inspection)
        separate(*paths)
        require(args.measured_root.lstat().st_ino != args.repeat_root.lstat().st_ino or
                args.measured_root.lstat().st_dev != args.repeat_root.lstat().st_dev,
                "fresh rebuild requires a distinct root")
        original = verify_original(args.original, args.manifest, expected, pin, control)
        if args.action == "audit":
            require(args.inspection is not None, "audit requires a fresh --inspection directory")
            from .audit import audit
            return audit(args, expected, pin, control, original)

        require(args.inspection is None, "run only collects the frozen matrix")
        check_root(args.measured_root, args.measured_receipt, expected)
        check_root(args.repeat_root, args.repeat_receipt, expected)
        args.matrix.mkdir(mode=0o700)
        write_new(args.matrix / "run.json", {
            "argv": sys.argv, "start": utc_now(), "variants": VARIANTS,
            "cells": [name for name, _, _ in call_cells(control)],
            "host": {"system": platform.system(), "machine": platform.machine(),
                     "release": platform.release(), "python": platform.python_version()},
            "package_count": len(lock["packages"]), "original": file_identity(args.manifest),
        })
        failed = False
        for name, driver, cell in call_cells(control):
            folder = args.matrix / name
            folder.mkdir(mode=0o700)
            opt = cell["optimization"]
            for variant in VARIANTS:
                root, receipt = (args.repeat_root, args.repeat_receipt) if variant == "TLM-repeat" else (
                    args.measured_root, args.measured_receipt)
                record = collect(folder / variant, root, receipt, expected, pin, control, driver, opt,
                                 variant, recipe(control, pin, expected, driver, opt, variant))
                print(name, variant, record["status"], flush=True)
                failed |= record["status"] != "captured"
        return int(failed)
    except (VerificationError, OSError, ValueError, KeyError) as exc:
        print(f"{args.action} unavailable: {exc}", file=sys.stderr)
        return 2
    finally:
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        print(f"{args.action} elapsed={time.monotonic() - started:.3f}s "
              f"children_maxrss={children.ru_maxrss}KiB", flush=True)


if __name__ == "__main__":
    sys.exit(main())
