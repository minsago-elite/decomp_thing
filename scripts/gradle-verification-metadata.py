#!/usr/bin/env python3
"""Maintain and check gradle/verification-metadata.xml (#2044).

finalize METADATA SUPPLEMENT FILES_2_1 SIGNATURES PREVIOUS_METADATA
    After Gradle regenerates METADATA, add the independently verified pins in
    SUPPLEMENT and scope every trusted key to exact pinned files. Gradle groups
    trusted keys by group or regular expression, so a correctly signed but unpinned
    version, classifier or metadata file would pass on its signature alone. After
    this step, each trusted key names group, name, version and file, only for
    pinned files that have a detached signature in the Gradle cache's FILES_2_1
    tree. Restore exact rules from PREVIOUS_METADATA for unchanged signed
    files. Verify all signature bytes before writing METADATA and SIGNATURES.

check COMMITTED REGENERATED SUPPLEMENT SIGNATURES KEYRING
    Compare only the artifact names and SHA-256 values. COMMITTED must pin
    exactly the artifacts of REGENERATED, a SHA-256-only regeneration, plus
    SUPPLEMENT; a supplement entry may also be generated, with the same SHA-256.
    Then validate the committed verification settings and trust rules on their
    own: SIGNATURES must list exactly the trusted files.

verify-cache METADATA SIGNATURES FILES_2_1
    Verify every pinned file, detached signature and file-specific full signing
    fingerprint. The armored keyring and unsigned exceptions are read beside
    METADATA. This is the cold online admission check.

build-repository METADATA SIGNATURES FILES_2_1 OUTPUT
    Copy every pinned artifact from a Gradle cache's files-2.1 tree into a new
    Maven-layout repository, keeping only files whose SHA-256 matches the
    metadata, plus exactly the detached .asc signatures listed in SIGNATURES. A
    file is published at the URL that its pinned Gradle Module file declares.
    Fail if a pinned artifact or listed signature is missing. Each module gets a
    maven-metadata.xml that lists exactly its pinned versions. Then write
    verified-repository.sha256.

validate-repository METADATA SIGNATURES REPOSITORY
    Fail unless REPOSITORY holds exactly the layout build-repository derives from
    METADATA and SIGNATURES, byte for byte: every pinned file, every listed
    signature, every version listing and the manifest. Run it before using a
    restored repository.
"""
import hashlib
import json
import re
import shutil
import sys
import subprocess
import tempfile
from contextlib import contextmanager
import xml.etree.ElementTree as ET
from xml.parsers import expat
from pathlib import Path
from xml.sax.saxutils import quoteattr

NS = "https://schema.gradle.org/dependency-verification"
Q = {"v": NS}
HEADER = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    f'<verification-metadata xmlns="{NS}" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
    f'xsi:schemaLocation="{NS} {NS}/dependency-verification-1.3.xsd">\n'
)
SHA256 = re.compile(r"[0-9a-f]{64}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
MANIFEST = "verified-repository.sha256"


def fail(message):
    raise SystemExit(f"gradle verification metadata: {message}")


def local(tag):
    return tag.removeprefix("{" + NS + "}")


XSI = "http://www.w3.org/2001/XMLSchema-instance"
ROOT_ATTRIBUTES = {"xmlns": NS, "xmlns:xsi": XSI,
                   "xsi:schemaLocation": f"{NS} {NS}/dependency-verification-1.3.xsd"}
RULE = ("group", "name", "version", "file", "regex")
# Gradle reads each SAX text callback of a setting on its own, so the source of a
# setting must be one literal: no CDATA, entity or character reference that would
# split it into several callbacks.
SETTING_LITERALS = {"verify-metadata": {b"true", b"false"}, "verify-signatures": {b"true", b"false"},
                    "keyring-format": {b"armored", b"binary"}}
# Every element Gradle reads, as (allowed attributes, required attributes,
# allowed children in order, children that may appear more than once, holds text).
SCHEMA = {
    "verification-metadata": (set(ROOT_ATTRIBUTES), {"xmlns"}, ["configuration", "components"], set(), False),
    "configuration": (set(), set(), ["verify-metadata", "verify-signatures", "keyring-format", "key-servers",
                                     "ignored-keys", "trusted-keys"], set(), False),
    "verify-metadata": (set(), set(), [], set(), True),
    "verify-signatures": (set(), set(), [], set(), True),
    "keyring-format": (set(), set(), [], set(), True),
    "key-servers": ({"enabled"}, {"enabled"}, [], set(), False),
    "ignored-keys": (set(), set(), ["ignored-key"], {"ignored-key"}, False),
    "ignored-key": ({"id", "reason"}, {"id"}, [], set(), False),
    "trusted-keys": (set(), set(), ["trusted-key"], {"trusted-key"}, False),
    "trusted-key": ({"id", *RULE}, {"id"}, ["trusting"], {"trusting"}, False),
    "trusting": (set(RULE), set(), [], set(), False),
    "components": (set(), set(), ["component"], {"component"}, False),
    "component": ({"group", "name", "version"}, {"group", "name", "version"}, ["artifact"], {"artifact"}, False),
    "artifact": ({"name"}, {"name"}, ["pgp", "sha256"], {"pgp"}, False),
    "sha256": ({"value", "origin", "reason"}, {"value"}, [], set(), False),
    "pgp": ({"value"}, {"value"}, [], set(), False),
}


def structure(path, generated):
    """Check the complete document as Gradle reads it, with namespaces ignored.

    Gradle parses this file without namespace processing, so a prefixed or
    differently namespaced element is just another element name to it. Every
    element, attribute and text node must match SCHEMA, the root must declare
    only the expected namespaces, and sections may not repeat. Committed
    metadata may not keep artifact-level <pgp> entries or regular-expression
    trust; only Gradle's generated input may.
    """
    data = Path(path).read_bytes()
    parser = expat.ParserCreate()
    stack = []

    def refuse(message):
        fail(f"{path}:{parser.CurrentLineNumber}: {message}")

    def start(name, attributes):
        if name not in SCHEMA or (not generated and name == "pgp"):
            refuse(f"unsupported element <{name}>")
        allowed, required, _, _, _ = SCHEMA[name]
        if not generated:
            allowed = allowed - {"regex"}
        if set(attributes) - allowed or required - set(attributes):
            refuse(f"<{name}> has unsupported or missing attributes {sorted(attributes)}")
        if stack:
            parent, seen, _, _ = stack[-1]
            order = SCHEMA[parent][2]
            if name not in order:
                refuse(f"<{name}> isn't allowed in <{parent}>")
            if seen and order.index(name) < order.index(seen[-1]):
                refuse(f"<{name}> is out of order in <{parent}>")
            if name in seen and name not in SCHEMA[parent][3]:
                refuse(f"<{name}> appears more than once in <{parent}>")
            seen.append(name)
        elif name != "verification-metadata":
            refuse(f"unexpected root <{name}>")
        else:
            for attribute, value in attributes.items():
                if ROOT_ATTRIBUTES[attribute] != value:
                    refuse(f"unexpected root {attribute}")
        if name in SETTING_LITERALS:
            # Remember where the start tag ends, to read the raw source text.
            opened = parser.CurrentByteIndex
            stack.append((name, [], [], data.index(b">", opened) + 1))
            return
        stack.append((name, [], [], None))

    def end(name):
        element, seen, text, source_start = stack.pop()
        if source_start is not None:
            source = data[source_start:parser.CurrentByteIndex] if data[parser.CurrentByteIndex:].startswith(
                b"</" + name.encode()) else b""
            if source not in SETTING_LITERALS[element]:
                refuse(f"<{element}> must contain exactly one of "
                       f"{sorted(v.decode() for v in SETTING_LITERALS[element])} as literal text")
        if element == "verification-metadata" and seen != ["configuration", "components"]:
            refuse("the document needs exactly one <configuration> and one <components>")
        if "".join(text).strip() and not SCHEMA[element][4]:
            refuse(f"<{element}> may not contain text")

    def characters(text):
        if stack:
            stack[-1][2].append(text)
        elif text.strip():
            refuse("text outside the document element")

    def forbidden(kind):
        return lambda *_: refuse(f"{kind} isn't allowed")

    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.CharacterDataHandler = characters
    parser.CommentHandler = forbidden("a comment")
    parser.StartCdataSectionHandler = forbidden("a CDATA section")
    parser.ProcessingInstructionHandler = forbidden("a processing instruction")
    parser.StartDoctypeDeclHandler = forbidden("a document type declaration")
    parser.EntityDeclHandler = forbidden("an entity declaration")
    try:
        parser.Parse(data, True)
    except expat.ExpatError as error:
        fail(f"{path}: {error}")


def parse(path, generated=False):
    structure(path, generated)
    try:
        return ET.parse(path).getroot()
    except ET.ParseError as error:
        fail(f"{path}: {error}")


def pins(root, path):
    """Map (group, name, version, file) to its single SHA-256."""
    result = {}
    for component in root.iterfind("v:components/v:component", Q):
        coordinate = tuple(component.attrib.get(k) for k in ("group", "name", "version"))
        if None in coordinate:
            fail(f"{path}: incomplete component {component.attrib}")
        for child in component:
            if local(child.tag) != "artifact":
                fail(f"{path}: unexpected <{local(child.tag)}> in {':'.join(coordinate)}")
        for artifact in component.iterfind("v:artifact", Q):
            for check in artifact:
                # <also-trust> under <sha256> would admit another checksum, and
                # any other element would change what Gradle accepts.
                if local(check.tag) not in ("sha256", "pgp") or len(check):
                    fail(f"{path}: {':'.join(coordinate)} {artifact.attrib.get('name')} has an unsupported "
                         f"<{local(check.tag)}> or nested element")
            values = [c.attrib.get("value") for c in artifact if local(c.tag) == "sha256"]
            if len(values) != 1 or not SHA256.fullmatch(values[0] or ""):
                fail(f"{path}: {':'.join(coordinate)} {artifact.attrib.get('name')} needs exactly one SHA-256")
            key = (*coordinate, artifact.attrib["name"])
            if not all(SAFE_NAME.fullmatch(part) for part in (*coordinate[0].split("."), *key[1:])):
                fail(f"{path}: unsafe Maven path {key}")
            if key in result:
                fail(f"{path}: duplicate artifact {key}")
            result[key] = values[0]
    return result


def supplement(path):
    result = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if (len(fields) != 5 or fields[0].count(":") != 2 or not SHA256.fullmatch(fields[2])
                or not (fields[3] == "-" or FINGERPRINT.fullmatch(fields[3])) or not fields[4].strip()):
            fail(f"{path}:{number}: expected group:name:version<TAB>file<TAB>sha256<TAB>signer or -<TAB>evidence")
        key = (*fields[0].split(":"), fields[1])
        if key in result:
            fail(f"{path}:{number}: duplicate entry")
        result[key] = (fields[2], None if fields[3] == "-" else fields[3], fields[4].strip())
    return result


def signatures(path):
    """Map (group, name, version, file) to the SHA-256 of file's .asc signature."""
    result = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3 or fields[0].count(":") != 2 or not SHA256.fullmatch(fields[2]):
            fail(f"{path}:{number}: expected group:name:version<TAB>file<TAB>sha256 of file.asc")
        key = (*fields[0].split(":"), fields[1])
        if key in result:
            fail(f"{path}:{number}: duplicate entry")
        result[key] = fields[2]
    return result


SIGNATURES_HEADER = """# Detached signatures that dependency verification relies on (#2044).
# Generated by scripts/gradle-dependency-verification.sh update; don't edit.
# Each file below is covered by an exact trusted-key rule in
# gradle/verification-metadata.xml, and the SHA-256 is that of the file's .asc.
# The verified repository must hold exactly these signatures.
# Fields, separated by one tab: group:name:version, file, SHA-256 of file.asc.
"""


def cache_candidates(files):
    candidates = {}
    for path in sorted(Path(files).glob("*/*/*/*/*")):
        parts = path.relative_to(files).parts
        if not path.is_symlink() and path.is_file() and all(SAFE_NAME.fullmatch(p) for p in parts):
            candidates.setdefault((*parts[:3], parts[4]), []).append(path)
    return candidates


def element(tag, attrib, indent, children=()):
    attributes = "".join(f" {k}={quoteattr(v)}" for k, v in attrib.items())
    if not children:
        return [f"{' ' * indent}<{tag}{attributes}/>"]
    return [f"{' ' * indent}<{tag}{attributes}>", *children, f"{' ' * indent}</{tag}>"]


def render(configuration, ignored, trust, components):
    lines = ["   <configuration>"]
    for tag, text in configuration:
        lines.append(f"      <{tag}>{text}</{tag}>" if text is not None else f'      <{tag} enabled="false"/>')
    if ignored:
        lines += element("ignored-keys", {}, 6, [l for a in ignored for l in element("ignored-key", a, 9)])
    if trust:
        keys = []
        for fingerprint in sorted(trust):
            rules = [dict(zip(("group", "name", "version", "file"), r)) for r in sorted(trust[fingerprint])]
            if len(rules) == 1:
                keys += element("trusted-key", {"id": fingerprint, **rules[0]}, 9)
            else:
                keys += element("trusted-key", {"id": fingerprint}, 9,
                                [l for r in rules for l in element("trusting", r, 12)])
        lines += element("trusted-keys", {}, 6, keys)
    lines.append("   </configuration>")
    lines.append("   <components>")
    for coordinate in sorted(components):
        artifacts = []
        for name in sorted(components[coordinate]):
            checks = [l for tag, attrib in components[coordinate][name] for l in element(tag, attrib, 12)]
            artifacts += element("artifact", {"name": name}, 9, checks)
        lines += element("component", dict(zip(("group", "name", "version"), coordinate)), 6, artifacts)
    lines.append("   </components>")
    return HEADER + "\n".join(lines) + "\n</verification-metadata>\n"


def matches(rule, coordinate, file):
    regex = rule.get("regex") == "true"
    for field, actual in zip(("group", "name", "version", "file"), (*coordinate, file)):
        expected = rule.get(field)
        if expected is not None and not (re.fullmatch(expected, actual) if regex else expected == actual):
            return False
    return True


def finalize(metadata, supplement_path, files, signatures_path, previous_metadata):
    root = parse(metadata, generated=True)
    prior = signatures(signatures_path) if Path(signatures_path).is_file() else {}
    extra = supplement(supplement_path)
    configuration = []
    for tag in ("verify-metadata", "verify-signatures", "keyring-format", "key-servers"):
        node = root.find(f"v:configuration/v:{tag}", Q)
        if tag == "key-servers":
            configuration.append((tag, None))  # always disabled for verification
        elif node is None or not node.text:
            fail(f"{metadata}: missing {tag}")
        else:
            configuration.append((tag, node.text))
    if dict(configuration[:3]) != {"verify-metadata": "true", "verify-signatures": "true", "keyring-format": "armored"}:
        fail(f"{metadata}: unexpected verification settings {configuration}")
    if root.find("v:configuration/v:trusted-artifacts", Q) is not None:
        fail(f"{metadata}: trusted-artifacts are not allowed")
    ignored = [dict(k.attrib) for k in root.iterfind("v:configuration/v:ignored-keys/v:ignored-key", Q)]
    components = {}
    artifact_keys = []
    for component in root.iterfind("v:components/v:component", Q):
        coordinate = tuple(component.attrib[k] for k in ("group", "name", "version"))
        for artifact in component.iterfind("v:artifact", Q):
            checks = [(local(c.tag), dict(c.attrib)) for c in artifact]
            # Artifact-level <pgp> entries become exact-file trusted-key rules
            # below, so their signatures are pinned like every other one.
            artifact_keys += [(a["value"], (*coordinate, artifact.attrib["name"])) for t, a in checks if t == "pgp"]
            components.setdefault(coordinate, {})[artifact.attrib["name"]] = [c for c in checks if c[0] == "sha256"]
    pins(root, metadata)
    for (group, name, version, file), (value, _, evidence) in extra.items():
        existing = components.get((group, name, version), {}).get(file)
        if existing is not None:
            # The generator records some of these only on some runs, for example
            # depending on whether the signing key could be fetched.
            if ("sha256", value) not in [(tag, attrib.get("value")) for tag, attrib in existing]:
                fail(f"{group}:{name}:{version} {file}: generated SHA-256 differs from {supplement_path}")
        components.setdefault((group, name, version), {})[file] = [
            ("sha256", {"value": value, "origin": "Independently verified", "reason": evidence})]
    trust = {}
    for key in root.iterfind("v:configuration/v:trusted-keys/v:trusted-key", Q):
        fingerprint = key.attrib["id"]
        if not FINGERPRINT.fullmatch(fingerprint):
            fail(f"trusted key is not a full fingerprint: {fingerprint}")
        own = {k: v for k, v in key.attrib.items() if k != "id"}
        rules = [dict(t.attrib) for t in key.iterfind("v:trusting", Q)] or [own]
        for rule in rules:
            if set(rule) - {"group", "name", "version", "file", "regex"}:
                fail(f"unsupported trusted-key rule {rule}")
            matched = {(*c, f) for c, files in components.items() for f in files if matches(rule, c, f)}
            if not matched:
                fail(f"trusted key {fingerprint} matches no pinned file: {rule}")
            trust.setdefault(fingerprint, set()).update(matched)
    for fingerprint, key in artifact_keys:
        if not FINGERPRINT.fullmatch(fingerprint):
            fail(f"{':'.join(key)}: artifact-level key is not a full fingerprint: {fingerprint}")
        trust.setdefault(fingerprint, set()).add(key)
    if ignored:
        fail(f"{metadata}: ignored signing keys are not permitted; verify the full fingerprint independently")
    for key, (_, signer, _) in extra.items():
        if signer is not None:
            trust.setdefault(signer, set()).add(key)
    # Keep trust only where the Gradle cache has the file's detached signature,
    # and pin that signature's bytes.
    pinned = {(*c, f): next(a["value"] for t, a in checks if t == "sha256")
              for c, files_ in components.items() for f, checks in files_.items()}
    if prior:
        # Offline Gradle generation can omit a key rule for a cached file.
        # Restore only the exact previously approved identity. The original
        # signature digest and its cryptographic verification are required below.
        with keyring_verifier(Path(metadata).with_name("verification-keyring.keys")) as (known, _):
            old_pins, old_signers = validate(parse(previous_metadata), previous_metadata, known,
                                             signatures_path, check_unsigned=False)
        for key in prior.keys() & pinned.keys():
            if pinned[key] != old_pins[key]:
                fail(f"{':'.join(key)}: artifact checksum changed for an already reviewed release")
            trust.setdefault(old_signers[key], set()).add(key)
    candidates = cache_candidates(files)
    urls = published_urls(pinned, lambda key, url: [p.read_bytes() for p in candidates.get(key, [])])
    signed = {}
    for fingerprint in list(trust):
        for key in sorted(trust[fingerprint]):
            asc = {p.read_bytes() for p in candidates.get((*key[:3], urls.get(key, key[3]) + ".asc"), [])}
            if len(asc) > 1:
                fail(f"{':'.join(key)} has more than one distinct signature in {files}")
            if not asc:
                trust[fingerprint].discard(key)
                continue
            digest = hashlib.sha256(asc.pop()).hexdigest()
            if signed.setdefault(key, digest) != digest:
                fail(f"{':'.join(key)} has conflicting signatures")
        if not trust[fingerprint]:
            del trust[fingerprint]
    for key, (_, signer, _) in extra.items():
        if signer is not None and key not in signed:
            fail(f"{':'.join(key)}: no signature for supplement signer {signer} in {files}")
    # A signature Gradle recorded for one artifact must be pinned, never dropped.
    unsigned = sorted({key for _, key in artifact_keys if key not in signed})
    if unsigned:
        fail(f"{len(unsigned)} artifact-level <pgp> entr(ies) have no detached signature in {files}, "
             f"for example {unsigned[:3]}")
    # Never drop a committed signature requirement silently, for example when a
    # key server or the cache didn't supply something this run.
    lost = sorted(k for k in prior if k in pinned and k not in signed)
    if lost:
        fail(f"{len(lost)} committed signature requirement(s) would be dropped, for example {lost[:3]}; "
             f"restore the key or signature, or remove the entry from {signatures_path} deliberately")
    replaced = sorted(key for key in prior.keys() & signed.keys() if prior[key] != signed[key])
    if replaced:
        fail(f"published detached signature changed for an already pinned file: {replaced[:3]}; "
             f"check the repository origin and review the replacement independently")
    # Offline generation can annotate cached metadata as unsigned even when
    # we have its pinned detached signature. Keep the independent supplement
    # evidence and remove only Gradle's inaccurate generated annotation.
    for group, name, version, file in signed:
        for _, check in components[group, name, version][file]:
            if check.get("origin") == "Generated by Gradle" and check.get("reason") == "Artifact is not signed":
                del check["reason"]
    xml = render(configuration, ignored, trust, components)
    detached = SIGNATURES_HEADER + "".join(
        f"{g}:{n}:{v}\t{f}\t{d}\n" for (g, n, v, f), d in sorted(signed.items()))
    # Validate the proposed files against the pre-existing keyring and reviewed
    # exceptions before either file replaces the previous policy.
    parent = Path(metadata).resolve().parent
    with tempfile.TemporaryDirectory(dir=parent, prefix=".verify-") as staging:
        staged = Path(staging)
        for policy in ("verification-keyring.keys", "verification-unsigned.tsv"):
            shutil.copyfile(parent / policy, staged / policy)
        staged_xml, staged_signatures = staged / "metadata.xml", staged / "signatures.tsv"
        staged_xml.write_text(xml, encoding="utf-8")
        staged_signatures.write_text(detached, encoding="utf-8")
        verify_cache(staged_xml, staged_signatures, files)
    Path(metadata).write_text(xml, encoding="utf-8")
    Path(signatures_path).write_text(detached, encoding="utf-8")


@contextmanager
def keyring_verifier(path):
    # Gradle's armored export omits UID self-certifications. Trust comes from
    # the committed full signing-key fingerprint for this exact artifact.
    build = Path(__file__).resolve().parents[1] / "build"
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build, prefix="gradle-keyring-") as directory:
        home = Path(directory)
        binary = home / "committed.gpg"
        base = ["gpg", "--no-options", "--batch", "--no-tty", "--homedir", directory,
                "--no-autostart", "--no-auto-key-retrieve"]
        def run(options, data=None):
            result = subprocess.run(base + options, input=data, capture_output=True, timeout=30)
            if result.returncode:
                fail(f"{path}: OpenPGP verification failed: {result.stderr.decode(errors='replace').strip()}")
            return result.stdout.decode("utf-8", errors="replace").splitlines()
        run(["--dearmor", "--output", str(binary), str(Path(path).resolve())])
        options = ["--no-default-keyring", "--keyring", str(binary),
                   "--allow-non-selfsigned-uid", "--trust-model", "always"]
        packets = run(options + ["--with-colons", "--with-fingerprint", "--with-subkey-fingerprint", "--list-keys"])
        known = {}
        primary = None
        for line in packets:
            fields = line.split(":")
            if fields[0] == "pub":
                primary = None
            if fields[0] == "fpr":
                fingerprint = fields[9]
                if primary is None:
                    primary = fingerprint
                if known.setdefault(fingerprint, primary) != primary:
                    fail(f"{path}: ambiguous primary key for {fingerprint}")

        def verify(key, artifact, detached, fingerprint):
            signature = home / "artifact.asc"
            signature.write_bytes(detached)
            status = run(options + ["--status-fd", "1", "--verify", str(signature), "-"], artifact)
            valid = [line.split() for line in status if line.startswith("[GNUPG:] VALIDSIG ")]
            signers = [(fields[2], fields[-1]) for fields in valid if len(fields) == 12]
            if signers != [(fingerprint, known[fingerprint])] or len(valid) != 1:
                fail(f"{':'.join(key)}: expected signing fingerprint {fingerprint} "
                     f"under primary {known[fingerprint]}, got {signers}")
        yield known, verify


def explicit_unsigned(path):
    unsigned = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if (len(fields) != 4 or fields[0].count(":") != 2 or not SHA256.fullmatch(fields[2])
                or not fields[3].strip()):
            fail(f"{path}:{number}: expected coordinate, file, SHA-256 and reason")
        key = (*fields[0].split(":"), fields[1])
        if key in unsigned:
            fail(f"{path}:{number}: duplicate unsigned artifact {key}")
        unsigned[key] = fields[2]
    return unsigned


def validate(root, path, known, signatures_path, check_unsigned=True):
    settings = {local(n.tag): n for n in root.find("v:configuration", Q)}
    expected = {"verify-metadata": "true", "verify-signatures": "true", "keyring-format": "armored"}
    for tag, value in expected.items():
        if tag not in settings or settings[tag].text != value:
            fail(f"{path}: {tag} must be {value}")
    if "key-servers" not in settings or settings["key-servers"].attrib != {"enabled": "false"}:
        fail(f"{path}: key servers must be disabled")
    if set(settings) - {*expected, "key-servers", "ignored-keys", "trusted-keys"}:
        fail(f"{path}: unexpected configuration {sorted(set(settings) - set(expected))}")
    for artifact in root.iterfind(".//v:trust", Q):
        fail(f"{path}: <trust> is not allowed: {artifact.attrib}")
    pinned = pins(root, path)
    trusted = {}
    for key in root.iterfind("v:configuration/v:trusted-keys/v:trusted-key", Q):
        fingerprint = key.attrib.get("id", "")
        if not FINGERPRINT.fullmatch(fingerprint):
            fail(f"{path}: trusted key is not a full fingerprint: {fingerprint}")
        if fingerprint not in known:
            fail(f"{path}: trusted key {fingerprint} is missing from the committed keyring")
        own = {k: v for k, v in key.attrib.items() if k != "id"}
        nested = [dict(t.attrib) for t in key.iterfind("v:trusting", Q)]
        if bool(own) == bool(nested):
            fail(f"{path}: trusted key {fingerprint} must have either inline or nested rules")
        for rule in nested or [own]:
            if set(rule) != {"group", "name", "version", "file"}:
                fail(f"{path}: trusted key {fingerprint} rule must name exactly group, name, version and file: {rule}")
            if (rule["group"], rule["name"], rule["version"], rule["file"]) not in pinned:
                fail(f"{path}: trusted key {fingerprint} trusts an unpinned file: {rule}")
            identity = tuple(rule[field] for field in ("group", "name", "version", "file"))
            if identity in trusted:
                fail(f"{path}: ambiguous or duplicate signer rule for {identity}")
            trusted[identity] = fingerprint
    listed = set(signatures(signatures_path))
    if listed != set(trusted):
        fail(f"{signatures_path} must list exactly the trusted files; unlisted {sorted(trusted.keys() - listed)[:3]}, "
             f"untrusted {sorted(listed - trusted.keys())[:3]}")
    if check_unsigned:
        # The exception file describes the candidate revision. A caller reading
        # the previous signed rules needs only the prior signer and SHA-256.
        unsigned = explicit_unsigned(Path(path).with_name("verification-unsigned.tsv"))
        if unsigned != {key: digest for key, digest in pinned.items() if key not in trusted}:
            fail(f"{path}: checksum-only artifacts must exactly match verification-unsigned.tsv")
    if settings.get("ignored-keys") is not None and len(settings["ignored-keys"]):
        fail(f"{path}: ignored signing keys are not permitted")
    return pinned, trusted


def check(committed_path, regenerated_path, supplement_path, signatures_path, keyring):
    with keyring_verifier(keyring) as (known, _):
        committed, trusted = validate(parse(committed_path), committed_path, known, signatures_path)
    regenerated = pins(parse(regenerated_path, generated=True), regenerated_path)
    extra = supplement(supplement_path)
    for key, (_, signer, _) in extra.items():
        if trusted.get(key) != signer:
            fail(f"{':'.join(key)}: trusted signer differs from {supplement_path}")
    conflicts = sorted(k for k in set(extra) & set(regenerated) if regenerated[k] != extra[k][0])
    if conflicts:
        fail(f"generated SHA-256 differs from {supplement_path}: {conflicts}")
    expected = {**regenerated, **{k: v for k, (v, _, _) in extra.items()}}
    problems = []
    for key in sorted(set(expected) | set(committed)):
        label = f"{':'.join(key[:3])} {key[3]}"
        if key not in committed:
            problems.append(f"+ {label} {expected[key]}  (resolved but not pinned)")
        elif key not in expected:
            problems.append(f"- {label} {committed[key]}  (pinned but no longer resolved)")
        elif committed[key] != expected[key]:
            problems.append(f"! {label} pinned {committed[key]}, resolved {expected[key]}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        fail(f"{len(problems)} artifact difference(s); run scripts/gradle-dependency-verification.sh update")
    print(f"{len(committed)} pinned artifacts match the resolved build "
          f"({len(extra)} supplemental); {len(trusted)} exact trusted-key rules, each with a pinned signature")


def module_urls(data, label):
    """Map each file name in a Gradle Module file to the URL it is published at."""
    try:
        module = json.loads(data)
    except ValueError as error:
        fail(f"{label}: invalid Gradle Module file: {error}")
    urls = {}
    for variant in module.get("variants", []):
        for entry in variant.get("files", []):
            name, url = entry.get("name"), entry.get("url")
            if not (isinstance(name, str) and isinstance(url, str) and SAFE_NAME.fullmatch(url)):
                fail(f"{label}: unsupported file entry {entry}")
            if urls.setdefault(name, url) != url:
                fail(f"{label}: {name} has more than one URL")
    return urls


def published_urls(pinned, read):
    """Map pinned files to the URL their pinned Gradle Module file declares."""
    published = {}
    for key in pinned:
        if key[3].endswith(".module"):
            data = next((d for d in read(key, key[3]) if hashlib.sha256(d).hexdigest() == pinned[key]), None)
            if data is not None:
                for name, url in module_urls(data, ":".join(key)).items():
                    if (*key[:3], name) in pinned:
                        published[(*key[:3], name)] = url
    return published


def repository_layout(pinned, read):
    """Return {relative path: bytes} for the pinned files that read() supplies.

    read(key, url) returns candidate byte strings for a pinned key published at
    url. Only bytes whose SHA-256 matches the pin are used. Files are published at
    the URL that their pinned Gradle Module file declares, and each module gets a
    maven-metadata.xml listing exactly its pinned versions, which Gradle reads for
    version ranges.
    """
    def pick(key, url):
        return next((d for d in read(key, url) if hashlib.sha256(d).hexdigest() == pinned[key]), None)

    published = published_urls(pinned, read)
    found, missing = {}, []
    for key in sorted(pinned):
        url = published.get(key, key[3])
        data = pick(key, url)
        if data is None:
            missing.append(key)
        else:
            found[(*key[:3], url)] = data
    if missing:
        fail(f"{len(missing)} pinned artifact(s) are missing or altered, for example {missing[:3]}")
    layout = {Path(*g.split("."), n, v, f).as_posix(): d for (g, n, v, f), d in found.items()}
    if len(layout) != len(pinned):
        fail("two pinned files map to the same repository path")
    versions = {}
    for group, name, version, _ in pinned:
        versions.setdefault((group, name), set()).add(version)
    for (group, name), values in sorted(versions.items()):
        listing = "".join(f"<version>{v}</version>" for v in sorted(values))
        layout[Path(*group.split("."), name, "maven-metadata.xml").as_posix()] = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f"<metadata><groupId>{group}</groupId><artifactId>{name}</artifactId>"
            f"<versioning><versions>{listing}</versions></versioning></metadata>\n").encode()
    return layout, published


def write_manifest(output, entries):
    manifest = "".join(f"{hashlib.sha256(d).hexdigest()}  {p}\n" for p, d in sorted(entries.items()))
    (output / MANIFEST).write_text(manifest, encoding="ascii")
    return hashlib.sha256(manifest.encode()).hexdigest()


def signature_paths(signed, published):
    return {Path(*g.split("."), n, v, published.get((g, n, v, f), f) + ".asc").as_posix(): (g, n, v, f)
            for g, n, v, f in signed}


def verify_layout(metadata, signatures_path, layout, published):
    with keyring_verifier(Path(metadata).with_name("verification-keyring.keys")) as (known, verify):
        _, trusted = validate(parse(metadata), metadata, known, signatures_path)
        for relative, key in signature_paths(trusted, published).items():
            verify(key, layout[relative[:-4]], layout[relative], trusted[key])


def cache_layout(metadata, signatures_path, files):
    pinned = pins(parse(metadata), metadata)
    signed = signatures(signatures_path)
    files = Path(files)
    candidates = cache_candidates(files)

    def read(key, url):
        return [p.read_bytes() for p in candidates.get(key, []) + candidates.get((*key[:3], url), [])]

    layout, published = repository_layout(pinned, read)
    # Exactly the committed detached signatures, so a repository can't lose or
    # replace the signature that a trusted-key rule relies on.
    for relative, key in signature_paths(signed, published).items():
        url = relative.rsplit("/", 1)[1]
        available = (p.read_bytes() for p in candidates.get((*key[:3], url), []))
        data = next((d for d in available if hashlib.sha256(d).hexdigest() == signed[key]), None)
        if data is None:
            fail(f"{files}: the pinned signature {url} of {':'.join(key[:3])} is missing or altered")
        layout[relative] = data
    verify_layout(metadata, signatures_path, layout, published)
    return layout, len(pinned), len(signed)


def verify_cache(metadata, signatures_path, files):
    _, artifacts, detached = cache_layout(metadata, signatures_path, files)
    print(f"verified {artifacts} pinned files and {detached} exact OpenPGP signatures in {files}")


def build_repository(metadata, signatures_path, files, output):
    output = Path(output)
    if output.exists() or output.is_symlink():
        fail(f"{output} already exists")
    layout, artifacts, detached = cache_layout(metadata, signatures_path, files)
    for relative, data in layout.items():
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    digest = write_manifest(output, layout)
    print(f"verified repository: {artifacts} pinned artifacts, {detached} verified signatures, "
          f"manifest {digest}")


def validate_repository(metadata, signatures_path, repository):
    """Require REPOSITORY to be exactly what the committed metadata determines."""
    pinned = pins(parse(metadata), metadata)
    signed = signatures(signatures_path)
    root = Path(repository)
    if root.is_symlink() or not root.is_dir():
        fail(f"{root} is not a directory")
    present = {}
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            fail(f"{root}: unexpected entry {relative}")
        if path.is_file() and relative != MANIFEST:
            present[relative] = path

    def read(key, url):
        path = present.get(Path(*key[0].split("."), *key[1:3], url).as_posix())
        return [path.read_bytes()] if path else []

    expected, published = repository_layout(pinned, read)
    expected_signatures = signature_paths(signed, published)
    for relative, path in present.items():
        if relative in expected:
            if path.read_bytes() != expected[relative]:
                fail(f"{root}: {relative} differs from the pinned content")
        elif relative in expected_signatures:
            detached = path.read_bytes()
            if hashlib.sha256(detached).hexdigest() != signed[expected_signatures[relative]]:
                fail(f"{root}: signature {relative} differs from the pinned signature")
            expected[relative] = detached
        else:
            fail(f"{root}: {relative} is neither a pinned file nor a pinned signature")
    absent = sorted((set(expected) | set(expected_signatures)) - set(present))
    if absent:
        fail(f"{root}: missing {absent[:3]}")
    manifest = root / MANIFEST
    verify_layout(metadata, signatures_path, expected, published)
    expected_manifest = "".join(f"{hashlib.sha256(d).hexdigest()}  {p}\n" for p, d in sorted(expected.items()))
    if not manifest.is_file() or manifest.read_text(encoding="ascii") != expected_manifest:
        fail(f"{root}: {MANIFEST} doesn't match the repository")
    print(f"verified repository matches {metadata}: {len(pinned)} pinned artifacts, "
          f"{len(signed)} pinned signatures, manifest "
          f"{hashlib.sha256(expected_manifest.encode()).hexdigest()}")


# Each command and its exact argument count. scripts/test-gradle-verification-metadata.py
# checks every invocation in the workflows, the Dockerfile and the scripts against it.
COMMANDS = {"verify-cache": (verify_cache, 3), "finalize": (finalize, 5), "check": (check, 5), "build-repository": (build_repository, 4),
            "validate-repository": (validate_repository, 3)}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS or len(sys.argv) - 2 != COMMANDS[sys.argv[1]][1]:
        raise SystemExit(__doc__)
    function, _ = COMMANDS[sys.argv[1]]
    function(*sys.argv[2:])


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        fail(str(error))
