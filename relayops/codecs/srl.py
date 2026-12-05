"""Legacy warehouse receipt medium (``clinic-intake.md``).

Each line is::

    sequence|crate|article|OP|keep_until|previous_id|<crc32-hex>

where the CRC32 is computed over the UTF-8 bytes of the body before the
final ``|`` and written as 8 hex digits.  ``OP`` is one of:

* ``R`` -- 收件 (receipt)
* ``X`` -- 经授权更正误记录 (authorized correction of a wrong entry)
* ``B`` -- 实物退交 (physical return hand-over)
* ``T`` -- 车端实际接手 (vehicle actually took over)

The existing reader is ``compat/warehouse_receipt.py``; this module is the
in-package equivalent plus a writer so new follow-up ledgers stay readable
by that same legacy terminal.
"""
from __future__ import annotations

import zlib
from dataclasses import dataclass
from pathlib import Path

OP_RECEIVE = "R"
OP_CORRECT = "X"
OP_RETURN = "B"
OP_TAKEOVER = "T"
OPERATIONS = {OP_RECEIVE, OP_CORRECT, OP_RETURN, OP_TAKEOVER}


class SrlCrcError(ValueError):
    pass


@dataclass(frozen=True)
class SrlEntry:
    seq: int
    crate: str
    article: str
    op: str
    keep_until: int
    previous_id: str
    digest: str
    line: str

    @classmethod
    def from_line(cls, line: str, verify: bool = True) -> "SrlEntry":
        body, digest = line.rsplit("|", 1)
        calc = f"{zlib.crc32(body.encode('utf-8')) & 0xFFFFFFFF:08x}"
        if verify and calc != digest.lower():
            raise SrlCrcError(f"SRL CRC mismatch: {line!r}")
        seq_s, crate, article, op, until_s, previous_id = body.split("|")
        if op not in OPERATIONS:
            raise ValueError(f"unknown SRL operation {op!r}")
        return cls(int(seq_s), crate, article, op, int(until_s),
                   previous_id, digest.lower(), line)


def crc_hex(body: str) -> str:
    return f"{zlib.crc32(body.encode('utf-8')) & 0xFFFFFFFF:08x}"


def encode_srl_line(seq: int, crate: str, article: str, op: str,
                    keep_until: int, previous_id: str) -> str:
    if op not in OPERATIONS:
        raise ValueError(f"unknown SRL operation {op!r}")
    body = f"{seq}|{crate}|{article}|{op}|{keep_until}|{previous_id}"
    return f"{body}|{crc_hex(body)}"


def parse_srl(text: str, verify: bool = True) -> list[SrlEntry]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        entries.append(SrlEntry.from_line(line, verify=verify))
    return entries


def parse_srl_file(path: str | Path, verify: bool = True) -> list[SrlEntry]:
    return parse_srl(Path(path).read_text(encoding="utf-8"), verify=verify)


def append_srl_line(path: str | Path, *fields) -> SrlEntry:
    """Append a new CRC-protected line to an ``.srl`` ledger and return it.

    Every line is written with its own trailing newline; callers may append
    repeatedly and the result stays a strict one-record-per-line medium
    readable by the legacy ``compat/warehouse_receipt.py`` reader (which does
    not skip blank lines).
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = encode_srl_line(*fields)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    return SrlEntry.from_line(line)
