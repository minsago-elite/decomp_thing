#!/usr/bin/env python3
"""Exercise real Docker-save-shaped archives (no container engine required)."""
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import subprocess
import struct
import zipfile
import unittest
from unittest.mock import patch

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


def image_with_layer(layer):
    # Save archives can put the manifest after digest-named blobs.
    return archive({
        "blobs/sha256/layer": layer,
        "config.json": b"{}",
        "manifest.json": b'[{"Config":"config.json","Layers":["blobs/sha256/layer"]}]',
    })


def zipped(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as jar:
        for name, data in entries.items():
            jar.writestr(name, data)
    return output.getvalue()


def skippable_zstd(layer):
    compressed = subprocess.check_output(["zstd", "-q", "-c"], input=layer)
    # Valid zstd stream: an arbitrary skippable frame preceding the data frame.
    return struct.pack("<II", 0x184D2A50, 4) + b"skip" + compressed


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

    def test_zstd_skippable_frame_canary(self):
        layer = skippable_zstd(archive({"resource": CANARY * 40}))
        self.assertNotIn(CANARY, layer)
        with self.assertRaisesRegex(scanner.ScanFailure, "compressed image layer"):
            self.check(image_with_layer(layer))

    def test_deflated_jar_canary(self):
        jar = zipped({"resource.properties": CANARY * 40})
        self.assertNotIn(CANARY, jar)
        with self.assertRaisesRegex(scanner.ScanFailure, "archive entry"):
            self.check(image_with_layer(archive({"opt/app.jar": jar})))

    def test_nested_deflated_archive_canary(self):
        jar = zipped({"nested.zip": zipped({"config": CANARY * 40})})
        self.assertNotIn(CANARY, jar)
        with self.assertRaisesRegex(scanner.ScanFailure, "archive entry"):
            self.check(image_with_layer(gzip.compress(archive({"opt/app.jar": jar}))))

    def test_unknown_layer_encoding_rejected(self):
        with self.assertRaisesRegex(scanner.ScanFailure, "unsupported or invalid image layer"):
            self.check(image_with_layer(b"not a supported tar archive"))

    def test_supported_clean_layers(self):
        layer = archive({"opt/app.jar": zipped({"nested.zip": zipped({"config": b"clean"})})})
        for encoded in (layer, gzip.compress(layer), skippable_zstd(layer), archive({})):
            with self.subTest(length=len(encoded)):
                self.assertEqual(1, self.check(image_with_layer(encoded)))

    def test_invalid_tar_after_valid_header_rejected(self):
        layer = archive({"file": b"clean"})
        # Header + padded file body are valid, but the next header is corrupt.
        broken = layer[:1024] + b"invalid".ljust(512, b"x") + layer[1536:]
        for encoded in (broken, gzip.compress(broken), skippable_zstd(broken)):
            with self.subTest(length=len(encoded)), self.assertRaisesRegex(
                    scanner.ScanFailure, "unsupported or invalid image layer"):
                self.check(image_with_layer(encoded))

    def test_archive_depth_and_size_limits_fail_closed(self):
        jar = zipped({"nested.jar": zipped({"config": b"clean"})})
        image = image_with_layer(archive({"opt/app.jar": jar}))
        with patch.object(scanner, "MAX_ARCHIVE_DEPTH", 1), self.assertRaisesRegex(
                scanner.ScanFailure, "depth or size limit"):
            self.check(image)
        with patch.object(scanner, "MAX_ARCHIVE_BYTES", len(jar) - 1), self.assertRaisesRegex(
                scanner.ScanFailure, "depth or size limit"):
            self.check(image)
        with patch.object(scanner, "MAX_EXPANDED_BYTES", 1), self.assertRaisesRegex(
                scanner.ScanFailure, "expansion or entry limit"):
            self.check(image)

    def test_unreadable_jar_fails_closed(self):
        with self.assertRaisesRegex(scanner.ScanFailure, "invalid or unreadable image archive"):
            self.check(image_with_layer(archive({"opt/app.jar": b"invalid zip"})))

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
