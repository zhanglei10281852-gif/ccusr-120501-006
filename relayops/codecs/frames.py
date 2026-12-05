"""0x5945 handheld short-range fragment frames.

Header (little-endian, 12 bytes)::

    magic:uint16 = 0x5945
    node:uint16        终端号
    boot:uint16        机身启动号 (may change across restarts)
    msgseq:uint16      报文号 (may be reused after reboot)
    part:uint8         片序, from 0
    count:uint8        总片
    payload_len:uint16

Followed by ``payload_len`` payload bytes and a little-endian uint32 CRC32
over the header *and* the payload.  Every frame carries its own CRC, so a
single corrupted fragment can be rejected without touching the others.

Receiving bytes, completing a whole message and persisting the submission
are deliberately modelled as separate stages (see ``FrameAssembler`` and
``PersistentInbox``).
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

MAGIC = 0x5945
HEADER = struct.Struct("<HHHHBBH")
HEADER_SIZE = HEADER.size  # 12
CRC_SIZE = 4


class FrameError(ValueError):
    pass


class BadMagic(FrameError):
    pass


class TruncatedFrame(FrameError):
    pass


class IncompleteFrames(FrameError):
    def __init__(self, key, missing):
        super().__init__(f"frame flow {key} missing parts {missing}")
        self.key = key
        self.missing = list(missing)


class FrameConflict(FrameError):
    pass


@dataclass(frozen=True)
class Frame:
    node: int
    boot: int
    msgseq: int
    part: int
    count: int
    payload: bytes
    crc_stored: int
    crc_ok: bool
    offset: int = 0

    @property
    def key(self) -> tuple[int, int, int]:
        return (self.node, self.boot, self.msgseq)

    @property
    def crc_calc(self) -> int:
        header = HEADER.pack(MAGIC, self.node, self.boot, self.msgseq,
                             self.part, self.count, len(self.payload))
        return zlib.crc32(header + self.payload) & 0xFFFFFFFF


def encode_frame(node: int, boot: int, msgseq: int, part: int, count: int,
                 payload: bytes) -> bytes:
    if not (0 <= part < count <= 255):
        raise ValueError("part/count out of range")
    if len(payload) > 0xFFFF:
        raise ValueError("payload too large for uint16 length")
    header = HEADER.pack(MAGIC, node, boot, msgseq, part, count, len(payload))
    crc = zlib.crc32(header + payload) & 0xFFFFFFFF
    return header + payload + struct.pack("<I", crc)


def parse_frame_at(data: bytes, offset: int = 0) -> tuple[Frame, int]:
    if len(data) - offset < HEADER_SIZE:
        raise TruncatedFrame(f"need {HEADER_SIZE} header bytes at {offset}")
    magic, node, boot, msgseq, part, count, plen = HEADER.unpack_from(data, offset)
    if magic != MAGIC:
        raise BadMagic(f"bad magic {magic:#06x} at {offset}")
    payload_start = offset + HEADER_SIZE
    payload_end = payload_start + plen
    crc_end = payload_end + CRC_SIZE
    if crc_end > len(data):
        raise TruncatedFrame(f"frame at {offset} exceeds buffer")
    payload = data[payload_start:payload_end]
    (crc_stored,) = struct.unpack_from("<I", data, payload_end)
    crc_calc = zlib.crc32(data[offset:payload_end]) & 0xFFFFFFFF
    frame = Frame(node, boot, msgseq, part, count, payload,
                  crc_stored, crc_stored == crc_calc, offset)
    return frame, crc_end


def iter_frames(data: bytes) -> Iterator[Frame]:
    """Yield every frame in a concatenated frame stream.

    A frame with a bad CRC is still yielded (``crc_ok=False``) so the
    receiver can count and reject it; the stream walk uses the declared
    length and therefore stays synchronised.
    """
    offset = 0
    while offset < len(data):
        frame, offset = parse_frame_at(data, offset)
        yield frame


@dataclass
class FrameAssembler:
    """Reassembles one (node, boot, msgseq) flow from out-of-order frames.

    Duplicate identical frames are idempotent; two different payloads for
    the same part are a conflict.  CRC-bad frames are counted and never
    stored.
    """
    node: int
    boot: int
    msgseq: int
    count: int | None = None
    parts: dict[int, bytes] = field(default_factory=dict)
    accepted: int = 0
    duplicates: int = 0
    bad_crc: int = 0
    conflicts: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[int, int, int]:
        return (self.node, self.boot, self.msgseq)

    def feed(self, frame: Frame) -> str:
        if frame.key != self.key:
            raise ValueError(f"frame key {frame.key} != assembler key {self.key}")
        if not frame.crc_ok:
            self.bad_crc += 1
            return "bad_crc"
        if self.count is None:
            self.count = frame.count
        elif self.count != frame.count:
            self.conflicts.append(
                f"count mismatch part {frame.part}: {self.count} != {frame.count}")
        if frame.part in self.parts:
            if self.parts[frame.part] == frame.payload:
                self.duplicates += 1
                return "duplicate"
            self.conflicts.append(f"conflicting payload for part {frame.part}")
            return "conflict"
        if frame.part >= (self.count or 256):
            self.conflicts.append(f"part {frame.part} outside count {self.count}")
            return "conflict"
        self.parts[frame.part] = frame.payload
        self.accepted += 1
        return "accepted"

    @property
    def missing(self) -> list[int]:
        if self.count is None:
            return list(range(256))
        return [i for i in range(self.count) if i not in self.parts]

    @property
    def complete(self) -> bool:
        return self.count is not None and not self.missing

    def assemble(self) -> bytes:
        if not self.complete:
            raise IncompleteFrames(self.key, self.missing)
        return b"".join(self.parts[i] for i in range(self.count))  # type: ignore[arg-type]

    def assemble_json(self):
        return json.loads(self.assemble().decode("utf-8"))


def assemble_stream(data: bytes) -> dict[tuple[int, int, int], FrameAssembler]:
    """Group all frames of a concatenated stream into assemblers."""
    flows: dict[tuple[int, int, int], FrameAssembler] = {}
    for frame in iter_frames(data):
        asm = flows.get(frame.key)
        if asm is None:
            asm = FrameAssembler(frame.node, frame.boot, frame.msgseq)
            flows[frame.key] = asm
        asm.feed(frame)
    return flows


def chunk_payload(message: bytes, chunk_size: int) -> list[bytes]:
    return [message[i:i + chunk_size] for i in range(0, len(message), chunk_size)]


def frame_message(node: int, boot: int, msgseq: int, message: bytes,
                  chunk_size: int = 29) -> list[bytes]:
    """Split a complete UTF-8 message into encoded 0x5945 frames."""
    chunks = chunk_payload(message, chunk_size)
    count = len(chunks)
    return [encode_frame(node, boot, msgseq, i, count, chunk)
            for i, chunk in enumerate(chunks)]


class PersistentInbox:
    """Durable storage for *complete* business messages.

    Receiving frames and reassembling a message are transport facts; only
    after the full payload is assembled and fsynced here does the submission
    become a persisted fact that the business layer may apply.
    """

    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _paths(self, flow_key: tuple[int, int, int], submission_id: str):
        node, boot, msgseq = flow_key
        stem = f"n{node}-b{boot}-m{msgseq}-{submission_id}"
        return self.dir / f"{stem}.payload", self.dir / f"{stem}.meta.json"

    def commit(self, flow_key: tuple[int, int, int], submission_id: str,
               payload: bytes, meta: dict) -> Path:
        payload_path, meta_path = self._paths(flow_key, submission_id)
        if payload_path.exists():
            existing = payload_path.read_bytes()
            if existing == payload:
                return payload_path  # idempotent re-submission
            raise FrameConflict(f"submission {submission_id} already persisted with different bytes")
        tmp = payload_path.with_suffix(".tmp")
        with open(tmp, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, payload_path)
        record = {
            "flow": list(flow_key),
            "submission_id": submission_id,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
            **meta,
        }
        tmp_meta = meta_path.with_suffix(".tmp.json")
        tmp_meta.write_text(json.dumps(record, ensure_ascii=False, indent=1),
                            encoding="utf-8")
        os.replace(tmp_meta, meta_path)
        return payload_path

    def list_messages(self) -> list[dict]:
        out = []
        for meta_path in sorted(self.dir.glob("*.meta.json")):
            out.append(json.loads(meta_path.read_text(encoding="utf-8")))
        return out
