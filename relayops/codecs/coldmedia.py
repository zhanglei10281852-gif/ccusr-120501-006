"""Old relay cold-recovery media records (``relay-media.md``).

The medium is a sequence of little-endian records::

    marker:uint16 = 0x4489
    generation:uint16          当班合法介质代次
    offset:uint32              声明的原包起始字节
    length:uint32              实际字节数
    <length bytes>
    crc32:uint32               covers header + payload

A tray may retain valid-CRC records from *before* a tray replacement.  A
reader must match the physical tray generation to the custody object and
must not treat an old-generation span as a whole-package custody permit.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

COLD_MAGIC = 0x4489
HEADER = struct.Struct("<HHII")
HEADER_SIZE = HEADER.size  # 12
CRC_SIZE = 4


@dataclass(frozen=True)
class ColdRecord:
    generation: int
    offset: int
    length: int
    payload: bytes
    crc_stored: int
    crc_ok: bool
    marker_ok: bool
    offset_in_media: int

    @property
    def range(self) -> tuple[int, int]:
        """Declared half-open range ``[offset, offset+length)`` of the original."""
        return self.offset, self.offset + self.length


def encode_cold_record(generation: int, offset: int, payload: bytes,
                       marker: int = COLD_MAGIC) -> bytes:
    header = HEADER.pack(marker, generation, offset, len(payload))
    crc = zlib.crc32(header + payload) & 0xFFFFFFFF
    return header + payload + struct.pack("<I", crc)


def parse_cold_media(data: bytes) -> list[ColdRecord]:
    records: list[ColdRecord] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < HEADER_SIZE:
            raise ValueError(f"truncated cold media header at {offset}")
        marker, generation, orig_offset, length = HEADER.unpack_from(data, offset)
        payload_start = offset + HEADER_SIZE
        payload_end = payload_start + length
        crc_end = payload_end + CRC_SIZE
        if crc_end > len(data):
            raise ValueError(f"cold record at {offset} exceeds media")
        payload = data[payload_start:payload_end]
        (crc_stored,) = struct.unpack_from("<I", data, payload_end)
        crc_calc = zlib.crc32(data[offset:payload_end]) & 0xFFFFFFFF
        records.append(ColdRecord(
            generation=generation, offset=orig_offset, length=length,
            payload=payload, crc_stored=crc_stored,
            crc_ok=crc_stored == crc_calc, marker_ok=marker == COLD_MAGIC,
            offset_in_media=offset))
        offset = crc_end
    return records


def generation_ranges(records: list[ColdRecord], generation: int,
                      only_valid: bool = True) -> list[tuple[int, int]]:
    """Return the original-package ranges held by the matching tray generation."""
    ranges = []
    for rec in records:
        if rec.generation != generation:
            continue
        if only_valid and not (rec.crc_ok and rec.marker_ok):
            continue
        ranges.append(rec.range)
    return sorted(ranges)


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping/adjacent half-open ranges."""
    if not ranges:
        return []
    ordered = sorted((int(s), int(e)) for s, e in ranges)
    merged: list[list[int]] = [list(ordered[0])]
    for start, end in ordered[1:]:
        if start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def ranges_cover(ranges: list[tuple[int, int]], total: int) -> bool:
    merged = merge_ranges(ranges)
    return bool(merged) and merged[0][0] == 0 and merged[-1][1] >= total and all(
        merged[i][1] == merged[i + 1][0] for i in range(len(merged) - 1))
