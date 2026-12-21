"""Code-only decoder adapters with strict byte and boundary comparison."""

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import tempfile

from .canonical import require

PREFIXES = frozenset({0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67,
                      0xf0, 0xf2, 0xf3, *range(0x40, 0x50)})


@dataclass(frozen=True)
class Instruction:
    address: int
    raw: bytes
    text: str
    kind: str | None = None
    target: int | None = None
    issue: str | None = None

    @property
    def end(self):
        return self.address + len(self.raw)


def classify(raw, text):
    prefix = next((i for i, byte in enumerate(raw) if byte not in PREFIXES), len(raw))
    opcode = raw[prefix:]
    require(opcode, "instruction contains only prefixes")
    first = opcode[0]
    second = opcode[1] if len(opcode) > 1 else None
    if first == 0xe8:
        return "ordinary-direct-call" if prefix == 0 and len(opcode) == 5 else "other-call"
    if first == 0x9a:
        return "other-call"
    if first == 0xff and second is not None:
        group = second >> 3 & 7
        if group in (2, 3):
            return "indirect-call"
        if group in (4, 5):
            return "indirect-jump"
    if first in (0xe9, 0xeb, 0xea):
        return "direct-jump"
    if (0x70 <= first <= 0x7f or 0xe0 <= first <= 0xe3 or opcode.startswith(b"\xc7\xf8")
            or first == 0x0f and second is not None and 0x80 <= second <= 0x8f):
        return "conditional-transfer"
    if first in (0xc2, 0xc3, 0xca, 0xcb, 0xcf):
        return "return"
    if (first in (0xcc, 0xcd, 0xce, 0xf1, 0xf4)
            or any(opcode.startswith(bytes.fromhex(value)) for value in (
                "0faa", "0f0b", "0f05", "0f07", "0f34", "0f35", "0f01c1", "0f01c2",
                "0f01c3", "0f01d8", "0f01d9", "0f01de", "c6f8"))):
        return "other-transfer"
    if any(re.match(r"^(call|j[a-z]|loop|ret|int|sys|ud|vmcall|hlt)", token)
           for token in text.lower().split()[:1]):
        return "possible-transfer"
    return None


def immediate(row):
    raw = row.raw
    i = next(index for index, byte in enumerate(raw) if byte not in PREFIXES)
    code = raw[i:]
    kind = classify(raw, row.text)
    if kind in ("ordinary-direct-call", "other-call", "direct-jump", "conditional-transfer"):
        if code[0] not in (0x9a, 0xea):
            head = 2 if code[0] in (0x0f, 0xc7) else 1
            target = row.end + int.from_bytes(code[head:], "little", signed=True)
            require(0 <= target < 1 << 64, "arithmetic-overflow")
            return target
    return None


_GNU_LINE = re.compile(r"\s*([0-9a-f]+):\s*\t([0-9a-f ]+)\t\s*(.*)")
_NASM_LINE = re.compile(r"([0-9A-F]+)\s+([0-9A-F]+)\s+(.*)")


def decode_prefix(tool, engine, address, data, scratch):
    """Only the input interval bytes are made available to the disassembler."""
    require(engine in ("gnu", "nasm") and data, "invalid decoder input")
    with tempfile.TemporaryDirectory(prefix="decode-", dir=scratch) as directory:
        path = Path(directory) / "code"
        path.write_bytes(data)
        if engine == "gnu":
            args = [tool, "-b", "binary", "-m", "i386:x86-64", "-D", "-z", "--insn-width=16",
                    f"--adjust-vma={address}", str(path)]
            pattern = _GNU_LINE
        else:
            args = [tool, "-w", "-b", "64", "-o", str(address), str(path)]
            pattern = _NASM_LINE
        result = subprocess.run(args, check=True, capture_output=True, timeout=15,
                                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    if result.stderr:
        return [], "inspection-failed"
    rows, cursor = [], address
    for line in result.stdout.decode("ascii").splitlines():
        match = pattern.fullmatch(line)
        if match is None:
            continue
        start, raw, text = int(match[1], 16), bytes.fromhex(match[2]), match[3].strip()
        if not (start == cursor and 0 < len(raw) <= 15 and text
                and not any(token in text for token in ("(bad)", "(invalid)", "db ", ".byte", ".word"))
                and raw == data[cursor - address:cursor - address + len(raw)]):
            return rows, "undecoded-range"
        row = Instruction(start, raw, text)
        try:
            if engine == "gnu":
                kind, target = classify(raw, text), immediate(row)
                if target is not None:
                    operand = re.search(r"(?:^|\s)(0x[0-9a-f]+)(?:\s|$)", text)
                    require(operand and int(operand[1], 16) == target, "unstable-bytes")
            else:
                from .recon_decode import interpret
                kind, target = interpret(row)
            row = Instruction(start, raw, text, kind, target)
        except ValueError as error:
            issue = str(error)
            if issue not in ("arithmetic-overflow", "unstable-bytes"):
                return rows, "undecoded-range"
            if engine == "gnu":
                kind = classify(raw, text)
            else:
                kind, _ = interpret(row, check_target=False)
            row = Instruction(start, raw, text, kind, None, issue)
        rows.append(row)
        cursor = row.end
    return rows, None if cursor == address + len(data) else "undecoded-range"


def decode(tool, engine, address, data, scratch):
    rows, reason = decode_prefix(tool, engine, address, data, scratch)
    require(reason is None, reason)
    for row in rows:
        require(row.issue is None, row.issue)
    return rows
