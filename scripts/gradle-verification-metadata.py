#!/usr/bin/env python3
"""Maintain and check gradle/verification-metadata.xml (#2044).

finalize METADATA SUPPLEMENT
    After Gradle regenerates METADATA, add the independently verified pins in
    SUPPLEMENT and scope every trusted key to exact pinned files. Gradle groups
    trusted keys by group or regular expression, so a correctly signed but unpinned
    version, classifier or metadata file would pass on its signature alone. After
    this step, each trusted key names group, name, version and file, and only for
    files that the metadata also pins by SHA-256.

check COMMITTED REGENERATED SUPPLEMENT KEYRING
    Compare only the artifact names and SHA-256 values. COMMITTED must pin
    exactly the artifacts of REGENERATED, a SHA-256-only regeneration, plus
    SUPPLEMENT; a supplement entry may also be generated, with the same SHA-256.
    Then validate the committed verification settings and trust rules
    on their own.

build-repository METADATA FILES_2_1 OUTPUT
    Copy every pinned artifact from a Gradle cache's files-2.1 tree into a new
    Maven-layout repository, keeping only files whose SHA-256 matches the
    metadata, plus their detached .asc signatures. A file is published at the
    URL that its pinned Gradle Module file declares. Fail if a pinned artifact
    is missing. Each module gets a maven-metadata.xml that lists exactly its
    pinned versions. Then write verified-repository.sha256.

validate-repository METADATA REPOSITORY
    Fail unless REPOSITORY holds exactly the layout build-repository derives from
    METADATA, byte for byte: every pinned file, every version listing and the
    manifest. The only other files allowed are detached .asc signatures of
    pinned files. Run it before using a restored repository.
"""
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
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


def parse(path):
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
        for artifact in component.iterfind("v:artifact", Q):
            values = [c.attrib.get("value") for c in artifact if local(c.tag) == "sha256"]
            if len(values) != 1 or not SHA256.fullmatch(values[0] or ""):
                fail(f"{path}: {':'.join(coordinate)} {artifact.attrib.get('name')} needs exactly one SHA-256")
            key = (*coordinate, artifact.attrib["name"])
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
        if len(fields) != 4 or fields[0].count(":") != 2 or not SHA256.fullmatch(fields[2]) or not fields[3].strip():
            fail(f"{path}:{number}: expected group:name:version<TAB>file<TAB>sha256<TAB>evidence")
        key = (*fields[0].split(":"), fields[1])
        if key in result:
            fail(f"{path}:{number}: duplicate entry")
        result[key] = (fields[2], fields[3].strip())
    return result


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


def finalize(metadata, supplement_path):
    root = parse(metadata)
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
    for component in root.iterfind("v:components/v:component", Q):
        coordinate = tuple(component.attrib[k] for k in ("group", "name", "version"))
        for artifact in component.iterfind("v:artifact", Q):
            components.setdefault(coordinate, {})[artifact.attrib["name"]] = [
                (local(c.tag), dict(c.attrib)) for c in artifact]
    pins(root, metadata)
    for (group, name, version, file), (value, evidence) in extra.items():
        existing = components.get((group, name, version), {}).get(file)
        if existing is not None:
            # The generator records some of these only on some runs, for example
            # depending on whether the signing key could be fetched.
            if ("sha256", value) not in [(tag, attrib.get("value")) for tag, attrib in existing]:
                fail(f"{group}:{name}:{version} {file}: generated SHA-256 differs from {supplement_path}")
            continue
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
    Path(metadata).write_text(render(configuration, ignored, trust, components), encoding="utf-8")


def keyring_ids(path):
    text = Path(path).read_text(encoding="utf-8")
    return set(re.findall(r"^(?:pub|sub) +([0-9A-F]{16})$", text, re.M))


def validate(root, path, keyring):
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
    known = keyring_ids(keyring)
    rules = 0
    for key in root.iterfind("v:configuration/v:trusted-keys/v:trusted-key", Q):
        fingerprint = key.attrib.get("id", "")
        if not FINGERPRINT.fullmatch(fingerprint):
            fail(f"{path}: trusted key is not a full fingerprint: {fingerprint}")
        if fingerprint[-16:] not in known:
            fail(f"{path}: trusted key {fingerprint} is missing from {keyring}")
        own = {k: v for k, v in key.attrib.items() if k != "id"}
        nested = [dict(t.attrib) for t in key.iterfind("v:trusting", Q)]
        if bool(own) == bool(nested):
            fail(f"{path}: trusted key {fingerprint} must have either inline or nested rules")
        for rule in nested or [own]:
            rules += 1
            if set(rule) != {"group", "name", "version", "file"}:
                fail(f"{path}: trusted key {fingerprint} rule must name exactly group, name, version and file: {rule}")
            if (rule["group"], rule["name"], rule["version"], rule["file"]) not in pinned:
                fail(f"{path}: trusted key {fingerprint} trusts an unpinned file: {rule}")
    return pinned, rules


def check(committed_path, regenerated_path, supplement_path, keyring):
    committed, rules = validate(parse(committed_path), committed_path, keyring)
    regenerated = pins(parse(regenerated_path), regenerated_path)
    extra = supplement(supplement_path)
    conflicts = sorted(k for k in set(extra) & set(regenerated) if regenerated[k] != extra[k][0])
    if conflicts:
        fail(f"generated SHA-256 differs from {supplement_path}: {conflicts}")
    expected = {**regenerated, **{k: v for k, (v, _) in extra.items()}}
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
          f"({len(extra)} supplemental); {rules} exact trusted-key rules are valid")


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

    published = {}
    modules = {k: pick(k, k[3]) for k in pinned if k[3].endswith(".module")}
    for key, data in modules.items():
        if data is not None:
            for name, url in module_urls(data, ":".join(key)).items():
                if (*key[:3], name) in pinned:
                    published[(*key[:3], name)] = url
    found, missing = {}, []
    for key in sorted(pinned):
        url = published.get(key, key[3])
        data = modules[key] if key in modules else pick(key, url)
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
    return layout, set(found)


def write_manifest(output, entries):
    manifest = "".join(f"{hashlib.sha256(d).hexdigest()}  {p}\n" for p, d in sorted(entries.items()))
    (output / MANIFEST).write_text(manifest, encoding="ascii")
    return hashlib.sha256(manifest.encode()).hexdigest()


def build_repository(metadata, files, output):
    pinned = pins(parse(metadata), metadata)
    files, output = Path(files), Path(output)
    if output.exists() or output.is_symlink():
        fail(f"{output} already exists")
    candidates = {}
    for path in sorted(files.glob("*/*/*/*/*")):
        parts = path.relative_to(files).parts
        if not path.is_symlink() and path.is_file() and all(SAFE_NAME.fullmatch(p) for p in parts):
            candidates.setdefault((*parts[:3], parts[4]), []).append(path)

    def read(key, url):
        return [p.read_bytes() for p in candidates.get(key, []) + candidates.get((*key[:3], url), [])]

    layout, published = repository_layout(pinned, read)
    # Detached signatures aren't pinned. Gradle uses them only to verify the
    # signature of a pinned file, whose SHA-256 it still checks, so a bad one can
    # only fail the build.
    for group, name, version, url in published:
        for path in candidates.get((group, name, version, url + ".asc"), [])[:1]:
            layout[Path(*group.split("."), name, version, url + ".asc").as_posix()] = path.read_bytes()
    for relative, data in layout.items():
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    digest = write_manifest(output, layout)
    signatures = sum(1 for p in layout if p.endswith(".asc"))
    print(f"verified repository: {len(pinned)} pinned artifacts, {signatures} signatures, "
          f"manifest {digest}")


def validate_repository(metadata, repository):
    """Require REPOSITORY to be exactly what the committed metadata determines."""
    pinned = pins(parse(metadata), metadata)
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
    signatures = {Path(*g.split("."), n, v, u + ".asc").as_posix() for g, n, v, u in published}
    for relative, path in present.items():
        if relative in expected:
            if path.read_bytes() != expected[relative]:
                fail(f"{root}: {relative} differs from the pinned content")
        elif relative not in signatures:
            fail(f"{root}: {relative} is not a pinned file")
    absent = sorted(set(expected) - set(present))
    if absent:
        fail(f"{root}: missing {absent[:3]}")
    manifest = root / MANIFEST
    entries = {r: p.read_bytes() for r, p in present.items()}
    expected_manifest = "".join(f"{hashlib.sha256(d).hexdigest()}  {p}\n" for p, d in sorted(entries.items()))
    if not manifest.is_file() or manifest.read_text(encoding="ascii") != expected_manifest:
        fail(f"{root}: {MANIFEST} doesn't match the repository")
    print(f"verified repository matches {metadata}: {len(pinned)} pinned artifacts, "
          f"{len(present) - len(expected)} signatures, manifest "
          f"{hashlib.sha256(expected_manifest.encode()).hexdigest()}")


def main():
    commands = {"finalize": (finalize, 2), "check": (check, 4), "build-repository": (build_repository, 3),
                "validate-repository": (validate_repository, 2)}
    if len(sys.argv) < 2 or sys.argv[1] not in commands or len(sys.argv) - 2 != commands[sys.argv[1]][1]:
        raise SystemExit(__doc__)
    function, _ = commands[sys.argv[1]]
    function(*sys.argv[2:])


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        fail(str(error))
