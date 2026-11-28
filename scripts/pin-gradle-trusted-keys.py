#!/usr/bin/env python3
"""Narrow Gradle's generated trusted keys to the exact pinned components (#2044).

Gradle aggregates PGP trust into group-wide and regular-expression rules, so a
signature from a trusted key would also admit an unpinned version of an artifact
in that group. This rewrites each trusted key as one exact group, name and
version entry per component that the rule matched and that the metadata pins
with SHA-256. Any other coordinate then needs its own checksum entry, so an
unpinned artifact fails verification even when it is signed.

The rewrite is deterministic and idempotent, so the update and check modes of
scripts/gradle-dependency-verification.sh produce identical files.
"""
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"v": "https://schema.gradle.org/dependency-verification"}
RULE_FIELDS = ("group", "name", "version")


def matches(rule, component):
    if set(rule) - {*RULE_FIELDS, "regex", "id"}:
        raise SystemExit(f"unsupported trusted-key attributes: {sorted(rule)}")
    regex = rule.get("regex") == "true"
    for field in RULE_FIELDS:
        expected = rule.get(field)
        if expected is None:
            continue
        actual = component[field]
        if not (re.fullmatch(expected, actual) if regex else expected == actual):
            return False
    return True


def pinned_components(root):
    result = []
    for node in root.iterfind("v:components/v:component", NS):
        artifacts = node.findall("v:artifact", NS)
        if not artifacts or not all(a.find("v:sha256", NS) is not None for a in artifacts):
            raise SystemExit(f"component without a SHA-256 pin: {node.attrib}")
        result.append({field: node.attrib[field] for field in RULE_FIELDS})
    return result


def trusted_rules(root):
    rules = []
    for key in root.iterfind("v:configuration/v:trusted-keys/v:trusted-key", NS):
        fingerprint = key.attrib["id"]
        if not re.fullmatch(r"[0-9A-F]{40}", fingerprint):
            raise SystemExit(f"trusted key is not a full fingerprint: {fingerprint}")
        own = {k: v for k, v in key.attrib.items() if k != "id"}
        nested = [dict(t.attrib) for t in key.findall("v:trusting", NS)]
        if own and nested:
            raise SystemExit(f"trusted key mixes inline and nested rules: {fingerprint}")
        rules.extend((fingerprint, rule) for rule in (nested or [own]))
    return rules


def render(pins):
    lines = ["      <trusted-keys>"]
    for fingerprint in sorted(pins):
        coordinates = sorted(pins[fingerprint])
        attributes = [f'group="{g}" name="{n}" version="{v}"' for g, n, v in coordinates]
        if len(attributes) == 1:
            lines.append(f'         <trusted-key id="{fingerprint}" {attributes[0]}/>')
        else:
            lines.append(f'         <trusted-key id="{fingerprint}">')
            lines.extend(f"            <trusting {a}/>" for a in attributes)
            lines.append("         </trusted-key>")
    lines.append("      </trusted-keys>")
    return "\n".join(lines)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: pin-gradle-trusted-keys.py gradle/verification-metadata.xml")
    path = Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    root = ET.fromstring(text)
    components = pinned_components(root)
    pins = {}
    for fingerprint, rule in trusted_rules(root):
        matched = [c for c in components if matches(rule, c)]
        if not matched:
            raise SystemExit(f"trusted key {fingerprint} matches no pinned component: {rule}")
        pins.setdefault(fingerprint, set()).update((c["group"], c["name"], c["version"]) for c in matched)
    block = re.compile(r"^      <trusted-keys>\n.*?^      </trusted-keys>$", re.M | re.S)
    if len(block.findall(text)) != 1:
        raise SystemExit("expected exactly one trusted-keys block")
    path.write_text(block.sub(lambda _: render(pins), text), encoding="utf-8")


if __name__ == "__main__":
    main()
