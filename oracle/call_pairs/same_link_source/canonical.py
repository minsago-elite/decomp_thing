"""Byte commitments, native identifiers and bounded relative evidence paths."""

from hashlib import sha256
import json
import re


class EvidenceError(ValueError):
    """A bound input is absent, inconsistent, or outside the supported scope."""


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def digest(data):
    return sha256(data).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def _unsupported(_):
    raise EvidenceError("non-integer JSON number")


def load(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_float=_unsupported, parse_constant=_unsupported)


_STRING_ESCAPES = str.maketrans({
    **{chr(code): f"\\u{code:04x}" for code in range(32)},
    '"': '\\"',
    "\\": "\\\\",
})


def _encode(value):
    if isinstance(value, str):
        return '"' + value.translate(_STRING_ESCAPES) + '"'
    if value is None or type(value) is bool:
        return json.dumps(value)
    if type(value) is int:
        require(-(1 << 63) <= value < 1 << 63, "JSON integer overflow")
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(map(_encode, value)) + "]"
    require(isinstance(value, dict) and all(isinstance(key, str) and key.isascii()
                                            for key in value), "invalid JSON object")
    return "{" + ",".join(_encode(key) + ":" + _encode(value[key])
                          for key in sorted(value)) + "}"


def canonical(value):
    return (_encode(value) + "\n").encode("utf-8")


def parse(data):
    value = load(data)
    require(canonical(value) == data, "noncanonical")
    return value


def commitment(value):
    return digest(canonical(value))


def file_identity(data):
    return [len(data), digest(data)]


def artifact_path(path):
    require(isinstance(path, str) and re.fullmatch(r"[A-Za-z0-9._/-]+", path)
            and not set(path.split("/")) & {"", ".", ".."}, "unsafe artifact path")
    return path


def installed_path(path):
    def component(text):
        return "".join(chr(byte) if chr(byte) in
                       "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
                       else f"_{byte:02x}" for byte in text.encode("utf-8"))

    require(path.startswith("/") and not set(path[1:].split("/")) & {"", ".", ".."},
            "unsafe locked path")
    return artifact_path("installed/" + "/".join(map(component, path[1:].split("/"))))


def aid(path):
    return "a/" + artifact_path(path)


def off(integer):
    require(type(integer) is int and 0 <= integer < 1 << 64, "arithmetic-overflow")
    return hex(integer)


def rid(locator):
    return "records/" + commitment(["record-v1", locator])


def identity(record, artifacts):
    entries = [[key, artifacts[key]["bytes"], artifacts[key]["sha256"]]
               for key in record["files"]]
    require(entries and sorted(set(record["files"])) == record["files"], "identity-mismatch")
    return commitment(["identity-v1", record, entries])


def source_id(subject, reader, producer, policy, role, census):
    return "oracle-" + commitment(["source-v1", subject, reader, producer,
                                   policy, "oracle", role, digest(census)])
