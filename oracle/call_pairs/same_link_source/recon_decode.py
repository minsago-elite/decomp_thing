"""Interpret the NASM disassembly without the producer's opcode classifier.

The mnemonic-based approach is adapted from candidate A (4e6473498cc3).
Only the validated unprefixed E8 form can supply an ordinary call.
"""

import re
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from .canonical import require
from .decoder import Instruction

PREFIXES = {"a16", "a32", "a64", "bnd", "es", "cs", "ss", "ds", "fs", "gs", "lock",
            "notrack", "o16", "o32", "o64", "rep", "repe", "repne", "repnz", "repz"}
TRAPS = {"int", "int1", "int3", "into", "icebp", "hlt", "ud0", "ud1", "ud2", "ud2a",
         "syscall", "sysret", "sysretq", "sysenter", "sysexit", "rsm", "vmcall", "vmlaunch",
         "vmresume", "vmrun", "vmmcall", "skinit", "xabort", "seamcall", "seamret", "tdcall"}


def interpret(row, *, check_target=True):
    words = row.text.lower().split()
    while words and (words[0] in PREFIXES or words[0].startswith("rex.")):
        words.pop(0)
    require(words, "undecoded-range")
    mnemonic, *operands = words
    operand = " ".join(operands)
    direct = re.fullmatch(r"(?:(?:short|near|word|dword|qword) )*(0x[0-9a-f]+)", operand)
    far = re.fullmatch(r"(?:far )?(?:word |dword )?0x[0-9a-f]+:0x[0-9a-f]+", operand)
    if mnemonic in {"call", "callq", "lcall"}:
        if direct and row.raw[:1] == b"\xe8" and len(row.raw) == 5:
            kind = "ordinary-direct-call"
        elif direct or far:
            kind = "other-call"
        else:
            kind = "indirect-call"
    elif mnemonic in {"jmp", "jmpq", "ljmp"}:
        kind = "direct-jump" if direct or far else "indirect-jump"
    elif mnemonic.startswith(("j", "loop")) or mnemonic == "xbegin":
        kind = "conditional-transfer"
    elif mnemonic.startswith(("ret", "iret", "lret")):
        kind = "return"
    elif mnemonic in TRAPS:
        kind = "other-transfer"
    else:
        kind = None
    if not (direct and kind and check_target):
        return kind, None
    target = int(direct[1], 16)
    if kind == "ordinary-direct-call":
        displacement = int.from_bytes(row.raw[1:], "little", signed=True)
        require(0 <= row.end + displacement < 1 << 64, "arithmetic-overflow")
        require(target == row.end + displacement, "unstable-bytes")
    require(0 <= target < 1 << 64, "arithmetic-overflow")
    return kind, target


def nasm_prefix(tool, address, data, scratch):
    require(data, "invalid decoder input")
    with TemporaryDirectory(prefix="decode-", dir=scratch) as directory:
        path = Path(directory) / "code"
        path.write_bytes(data)
        result = run([tool, "-w", "-b", "64", "-o", str(address), str(path)],
                     check=True, capture_output=True, timeout=15, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    if result.stderr:
        return [], "inspection-failed"
    rows, consumed = [], 0
    for line in result.stdout.decode("ascii").splitlines():
        columns = line.split(maxsplit=2)
        if len(columns) != 3:
            return rows, "undecoded-range"
        va, encoded, text = columns
        if (not re.fullmatch(r"[0-9A-F]+", va) or int(va, 16) != address + consumed
                or not re.fullmatch(r"(?:[0-9A-F]{2}){1,15}", encoded)
                or text.split()[0] in ("db", "(bad)", "(invalid)")):
            return rows, "undecoded-range"
        raw = bytes.fromhex(encoded)
        if not data.startswith(raw, consumed):
            return rows, "undecoded-range"
        observed = Instruction(address + consumed, raw, text)
        try:
            kind, target = interpret(observed)
            issue = None
        except ValueError as error:
            issue = str(error)
            if issue not in ("arithmetic-overflow", "unstable-bytes"):
                return rows, "undecoded-range"
            kind, target = interpret(observed, check_target=False)
        rows.append(Instruction(observed.address, raw, text, kind, target, issue))
        consumed += len(raw)
    return rows, None if consumed == len(data) else "undecoded-range"
