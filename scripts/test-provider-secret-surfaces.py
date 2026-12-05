#!/usr/bin/env python3
"""Exercise real Docker-save-shaped archives (no container engine required)."""
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("scanner", ROOT / "scripts/check-provider-secret-surfaces.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)
CANARY = b"synthetic-test-marker-not-a-credential"


def archive(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        for name, data in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    return output.getvalue()


def saved_image(first, second, config=b"{}", compressed=False):
    layers = [archive({"removed.txt": first}), archive({".wh.removed.txt": second})]
    if compressed:
        layers[0] = gzip.compress(layers[0])
    return archive({
        "manifest.json": json.dumps([{"Config": "config.json",
                                      "Layers": ["old/layer.tar", "new/layer.tar"]}]).encode(),
        "config.json": config,
        "old/layer.tar": layers[0],
        "new/layer.tar": layers[1],
    })


class TestScanner(unittest.TestCase):
    def setUp(self):
        parent = ROOT / "build"
        parent.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "image.tar"

    def check(self, content):
        self.path.write_bytes(content)
        return scanner.scan_image(self.path, (CANARY,))

    def test_clean_layers(self):
        self.assertEqual(2, self.check(saved_image(b"clean", b"")))

    def test_leak_in_deleted_layer(self):
        for compressed in (False, True):
            with self.subTest(compressed=compressed), self.assertRaisesRegex(
                    scanner.ScanFailure, "image (?:archive|layer)|compressed image layer"):
                self.check(saved_image(CANARY, b"", compressed=compressed))

    def test_leak_in_final_layer(self):
        with self.assertRaisesRegex(scanner.ScanFailure, "image (?:archive|layer)|compressed image layer"):
            self.check(saved_image(b"clean", CANARY))

    def test_leak_in_config_history(self):
        with self.assertRaisesRegex(scanner.ScanFailure, "image archive"):
            self.check(saved_image(b"", b"", json.dumps({"history": [{
                "created_by": CANARY.decode()}]}).encode()))

    def test_missing_layer(self):
        with self.assertRaisesRegex(scanner.ScanFailure, "missing image config or layer"):
            self.check(archive({"manifest.json": b'[{"Config":"config","Layers":["missing"]}]',
                                "config": b"{}"}))

    def test_cross_read_boundary(self):
        with self.assertRaisesRegex(scanner.ScanFailure, "stdout"):
            scanner.scan(io.BytesIO(b"a" * (scanner.CHUNK - 3) + CANARY), (CANARY,), "stdout")

    def test_streams_on_failed_command(self):
        import sys
        # Do not send the tested marker on the process argv.
        env = {"CANARY": CANARY.decode()}
        for destination in ("stdout", "stderr"):
            with self.subTest(destination=destination), self.assertRaisesRegex(
                    scanner.ScanFailure, destination):
                scanner.captured([sys.executable, "-c",
                                  f"import os,sys; print(os.environ['CANARY'], file=sys.{destination}); sys.exit(1)"],
                                 env, Path(self.temp.name), "test", (CANARY,))


if __name__ == "__main__":
    unittest.main()
