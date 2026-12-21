#!/usr/bin/env python3
"""Fast controls for the shipped-record path gate; no Gradle or browser substitution."""
import importlib.util
import json
import pathlib
import unittest

CASE_TABLE = pathlib.Path(__file__).resolve().parent.parent / "src/test/resources/build-record-path-text-cases.json"

spec = importlib.util.spec_from_file_location("reproducible_jar", pathlib.Path(__file__).with_name("check-reproducible-jar.py"))
reproducible_jar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reproducible_jar)


def records(compiler="${BUILD_ROOT}/compiler"):
    document = {
        "compiler": {"path": compiler, "versionCommand": [compiler, "--version"], "version": "cc fixture 1.0"},
        "compilation": {
            "arguments": [compiler, "${BUILD_ROOT}/source.c", "-o", "${BUILD_ROOT}/helper"],
            "workingDirectory": "/",
            "environment": {"HOME": "${BUILD_ROOT}/home", "TMPDIR": "${BUILD_ROOT}/tmp", "PATH": "/usr/bin:/bin"},
        },
    }
    return {name: json.dumps(document).encode() for name in reproducible_jar.BUILD_RECORDS}


class SharedPathTextCaseTableTest(unittest.TestCase):
    """The table BuildRecordPathTextTest.kt reads; the scan must classify every case the same way."""

    def setUp(self):
        self.table = json.loads(CASE_TABLE.read_text(encoding="ascii"))
        self.cases = self.table["cases"]

    def test_table_names_the_scan_constants_and_every_group(self):
        self.assertEqual(reproducible_jar.MAXIMUM_DECODE_ROUNDS, self.table["maximumDecodeRounds"])
        self.assertGreaterEqual(len(self.cases), 60)
        self.assertLessEqual({"posix", "windows", "drive", "label-without-space", "percent-encoded",
                              "percent-encoded-twice", "percent-encoded-to-the-cap", "still-encoded-after-the-cap",
                              "whitespace-splits-runs", "plain"}, {case["group"] for case in self.cases})

    def test_every_case_is_classified_as_the_kotlin_rule_neutralizes_it(self):
        for case in self.cases:
            with self.subTest(text=case["text"]):
                self.assertEqual(case["text"] != case["neutralized"], reproducible_jar.carries_path_text(case["text"]))
                self.assertFalse(reproducible_jar.carries_path_text(case["neutralized"]))

    def test_every_case_is_scanned_the_same_way_as_a_value_and_as_a_member_name(self):
        for case in self.cases:
            carries = case["text"] != case["neutralized"]
            for name in reproducible_jar.BUILD_RECORDS:
                with self.subTest(text=case["text"], name=name, place="version"):
                    archive = records()
                    document = json.loads(archive[name])
                    document["compiler"]["version"] = case["text"]
                    archive[name] = json.dumps(document).encode()
                    self.assertEqual([f"build-host path text in {name}: compiler.version"] if carries else [],
                                     reproducible_jar.build_record_path_failures(archive))
                with self.subTest(text=case["text"], name=name, place="member name"):
                    archive = records()
                    document = json.loads(archive[name])
                    document["compiler"][case["text"]] = True
                    archive[name] = json.dumps(document).encode()
                    self.assertEqual([f"build-host path text in {name}: member name 3 of compiler"] if carries else [],
                                     reproducible_jar.build_record_path_failures(archive))

    def test_text_still_encoded_after_the_cap_fails_closed(self):
        encoded = "/home"
        for _ in range(reproducible_jar.MAXIMUM_DECODE_ROUNDS):
            encoded = encoded.replace("%", "%25").replace("/", "%2F")
        self.assertTrue(reproducible_jar.carries_path_text(encoded))
        self.assertTrue(reproducible_jar.carries_path_text(encoded.replace("%", "%25")))
        harmless = "100%"
        for _ in range(reproducible_jar.MAXIMUM_DECODE_ROUNDS):
            harmless = harmless.replace("%", "%25")
        self.assertFalse(reproducible_jar.carries_path_text(harmless))
        self.assertTrue(reproducible_jar.carries_path_text(harmless.replace("%", "%25")))


class BuildRecordPathsTest(unittest.TestCase):
    def test_logical_locations_and_exact_platform_constants_pass(self):
        self.assertEqual([], reproducible_jar.build_record_path_failures(records()))

    def test_user_local_and_system_compiler_locations_fail_outside_checkout(self):
        for compiler in ("/home/developer/.local/toolchain/cc", "/opt/private/toolchain/cc", "/usr/bin/cc"):
            with self.subTest(compiler=compiler):
                failures = reproducible_jar.build_record_path_failures(records(compiler))
                self.assertEqual(9, len(failures))  # path, versionCommand[0], compile argv[0] in each record

    def test_build_record_executable_alias_is_checked_too(self):
        archive = records()
        name = reproducible_jar.BUILD_RECORDS[1]
        archive[name] = json.dumps({"compiler": {"executable": "/home/developer/toolchain/cc"}}).encode()
        self.assertEqual([f"build-host path text in {name}: compiler.executable"],
                         reproducible_jar.build_record_path_failures(archive))

    def test_version_text_and_rewritten_platform_paths_cannot_hide_host_paths(self):
        for path, value in (("version", "cc fixture (/home/developer/private/toolchain)"),
                            ("workingDirectory", "/home/developer"),
                            ("PATH", "/home/developer/bin:/usr/bin:/bin")):
            with self.subTest(path=path):
                archive = records()
                name = reproducible_jar.BUILD_RECORDS[0]
                document = json.loads(archive[name])
                if path == "version":
                    document["compiler"][path] = value
                elif path == "PATH":
                    document["compilation"]["environment"][path] = value
                else:
                    document["compilation"][path] = value
                archive[name] = json.dumps(document).encode()
                self.assertEqual(1, len(reproducible_jar.build_record_path_failures(archive)))

    def test_quoted_embedded_and_relative_path_text_fails_in_any_field(self):
        banners = ("cc 1.0 ('/home/builder/sdk')", 'cc 1.0 "/home/builder/sdk"', "cc 1.0 -I/home/builder/sdk",
                   "cc 1.0 --sysroot=/opt/sdk", "cc 1.0 [/opt/sdk]", "cc 1.0 prefix:/opt/sdk", "cc 1.0 ~/sdk",
                   "cc 1.0 sdk/bin", "cc 1.0 (file:///home/builder/sdk)", "cc 1.0 ${BUILD_ROOT}/compiler",
                   "cc SDK C:\\Users\\builder\\sdk", "cc SDK 'C:\\Users\\builder\\sdk'", "cc -IC:\\sdk",
                   "cc \\\\buildhost\\share\\sdk", "cc sdk\\bin", "cc D:sdk", "cc (D:sdk)", "cc --sysroot=D:sdk",
                   "cc %2Fhome%2Fbuilder%2Fsdk", "cc %2fhome%2fbuilder", "cc %5CUsers%5cbuilder", "cc -ID:sdk",
                   "cc -LD:sdk", "cc -isystemD:sdk", "cc '-ID:sdk'", "cc v:1.0")
        for name in reproducible_jar.BUILD_RECORDS:
            for banner in banners:
                with self.subTest(name=name, banner=banner):
                    archive = records()
                    document = json.loads(archive[name])
                    document["compiler"]["version"] = banner
                    archive[name] = json.dumps(document).encode()
                    self.assertEqual([f"build-host path text in {name}: compiler.version"],
                                     reproducible_jar.build_record_path_failures(archive))

    def test_only_whole_plain_build_root_locations_are_logical(self):
        for location in ("${BUILD_ROOT}/../compiler", "${BUILD_ROOT}/tmp/../../etc", "${BUILD_ROOT}//compiler",
                         "${BUILD_ROOT}/", "${BUILD_ROOT}/compiler/", "-I${BUILD_ROOT}/include",
                         "${BUILD_ROOT}/compiler /home/builder", "${BUILD_ROOT}/home:/home/builder",
                         "${BUILD_ROOT}/.hidden", "/${BUILD_ROOT}/compiler"):
            with self.subTest(location=location):
                archive = records()
                name = reproducible_jar.BUILD_RECORDS[2]
                document = json.loads(archive[name])
                document["compilation"]["environment"]["HOME"] = location
                archive[name] = json.dumps(document).encode()
                self.assertEqual([f"build-host path text in {name}: compilation.environment.HOME"],
                                 reproducible_jar.build_record_path_failures(archive))

    def test_neutralized_and_colon_bearing_plain_banners_pass(self):
        # Only a letter-colon directly followed by text counts as a drive; `v:1.0` above is the
        # accepted over-refusal, while a label whose colon ends its token stays ordinary text.
        for banner in ("cc 1.0 ${REDACTED_PATH}", "cc: (Distribution 4:14.2.0-1) 14.2.0", "cc 1.0 target:x86_64",
                       "cc v: 1.0", "cc 1.0 v:", "cc C: 1.0", "cc -v: 1.0",
                       "x86_64-pc-linux-gnu-gcc:release (Distribution 100% 2F) 16.2.1"):
            with self.subTest(banner=banner):
                archive = records()
                for name in reproducible_jar.BUILD_RECORDS:
                    document = json.loads(archive[name])
                    document["compiler"]["version"] = banner
                    archive[name] = json.dumps(document).encode()
                self.assertEqual([], reproducible_jar.build_record_path_failures(archive))

    def test_windows_spellings_fail_in_recipe_fields_too(self):
        for field, value in (("HOME", "C:\\Users\\builder"), ("TMPDIR", "${BUILD_ROOT}\\tmp"), ("PATH", "C:/usr/bin:/bin")):
            with self.subTest(field=field):
                archive = records()
                name = reproducible_jar.BUILD_RECORDS[0]
                document = json.loads(archive[name])
                document["compilation"]["environment"][field] = value
                archive[name] = json.dumps(document).encode()
                self.assertEqual([f"build-host path text in {name}: compilation.environment.{field}"],
                                 reproducible_jar.build_record_path_failures(archive))

    def test_member_names_are_scanned_like_values(self):
        for name in reproducible_jar.BUILD_RECORDS:
            for key in ("/home/builder/sdk", "sdk/bin", "C:\\Users\\builder\\sdk", "\\\\buildhost\\share", "D:sdk",
                        "${BUILD_ROOT}/compiler", "%2fhome%2Fsdk", "%252fhome%252Fsdk",
                        "%255C%255cserver%255Cshare", "%252525252Fhome"):
                with self.subTest(name=name, key=key, place="document"):
                    archive = records()
                    archive[name] = json.dumps({key: True}).encode()
                    self.assertEqual([f"build-host path text in {name}: member name 0 of the document"],
                                     reproducible_jar.build_record_path_failures(archive))
                with self.subTest(name=name, key=key, place="nested"):
                    archive = records()
                    document = json.loads(archive[name])
                    # A clean value or a nested object under the name must not excuse it.
                    document["compilation"]["environment"][key] = {"nested": ["${BUILD_ROOT}/home"]}
                    archive[name] = json.dumps(document).encode()
                    self.assertEqual([f"build-host path text in {name}: member name 3 of compilation.environment"],
                                     reproducible_jar.build_record_path_failures(archive))

    def test_duplicate_member_names_cannot_hide_an_earlier_value(self):
        hidden = ('{"group":{"sdk/foo":0},"group":{}}', '{"version":"/home/builder/sdk","version":"cc 1.0"}',
                  '{"compiler":{"path":"/home/builder/cc","path":"${BUILD_ROOT}/compiler"}}',
                  '{"outer":[{"deep":{"k":"C:\\\\sdk","k":""}}]}', '{"same":1,"same":1}')
        for name in reproducible_jar.BUILD_RECORDS:
            for text in hidden:
                with self.subTest(name=name, text=text):
                    archive = records()
                    archive[name] = text.encode()
                    self.assertEqual([f"invalid shipped build record {name}: DuplicateMemberName"],
                                     reproducible_jar.build_record_path_failures(archive))

    def test_missing_or_invalid_records_fail_closed(self):
        self.assertEqual(3, len(reproducible_jar.build_record_path_failures({})))
        archive = records()
        archive[reproducible_jar.BUILD_RECORDS[0]] = b"not JSON"
        self.assertEqual(1, len(reproducible_jar.build_record_path_failures(archive)))


if __name__ == "__main__":
    unittest.main()
