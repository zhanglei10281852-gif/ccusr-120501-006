"""Near-field reader records (``platen.md``).

Each record is a 15-byte little-endian payload followed by a 4-byte
little-endian CRC32 covering the payload::

    counter:uint16, boot:uint16, scan:uint32, tag:uint32,
    crate_index:uint16, mode:uint8

``mode``: 1 = placed into box (入箱), 2 = split out (拆出),
3 = actually taken away (实际取走).

The raw ``tag`` is resolved to a ``batch:serial`` identity through the
reader identity table (``fixtures/beam-reads.json``) or a runtime directory;
the optical gate independently counts pieces but never knows their names.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

LAYOUT = struct.Struct("<HHIIHB")
PAYLOAD_SIZE = LAYOUT.size  # 15
RECORD_SIZE = PAYLOAD_SIZE + 4  # 19

MODE_IN_BOX = 1
MODE_SPLIT_OUT = 2
MODE_TAKEN = 3

MODE_NAMES = {
    MODE_IN_BOX: "in_box",
    MODE_SPLIT_OUT: "split_out",
    MODE_TAKEN: "taken",
}


@dataclass(frozen=True)
class PlatenRecord:
    counter: int
    boot: int
    scan: int
    tag: int
    crate_index: int
    mode: int
    crc_stored: int
    crc_ok: bool
    offset: int = 0

    @property
    def mode_name(self) -> str:
        return MODE_NAMES.get(self.mode, f"mode-{self.mode}")


def encode_platen(counter: int, boot: int, scan: int, tag: int,
                  crate_index: int, mode: int) -> bytes:
    payload = LAYOUT.pack(counter, boot, scan, tag, crate_index, mode)
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return payload + struct.pack("<I", crc)


def parse_platen_dump(data: bytes, strict: bool = True) -> list[PlatenRecord]:
    """Parse a concatenated platen record dump (``tag-reader.bin`` etc.)."""
    records: list[PlatenRecord] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < RECORD_SIZE:
            if strict:
                raise ValueError(
                    f"trailing {len(data) - offset} bytes at {offset} "
                    f"cannot form a platen record")
            break
        counter, boot, scan, tag, crate_index, mode = LAYOUT.unpack_from(data, offset)
        (crc_stored,) = struct.unpack_from("<I", data, offset + PAYLOAD_SIZE)
        crc_calc = zlib.crc32(data[offset:offset + PAYLOAD_SIZE]) & 0xFFFFFFFF
        records.append(PlatenRecord(
            counter=counter, boot=boot, scan=scan, tag=tag,
            crate_index=crate_index, mode=mode, crc_stored=crc_stored,
            crc_ok=crc_stored == crc_calc, offset=offset))
        offset += RECORD_SIZE
    return records
