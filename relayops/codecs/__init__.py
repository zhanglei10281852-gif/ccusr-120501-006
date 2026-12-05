"""Wire protocol codecs for the relay integration.

* :mod:`relayops.codecs.frames` -- 0x5945 handheld fragment frames with an
  independent CRC32 per frame (``protocol.md``).
* :mod:`relayops.codecs.platen` -- near-field reader records
  (``platen.md``).
* :mod:`relayops.codecs.coldmedia` -- 0x4489 cold relay tray records
  (``relay-media.md``).
* :mod:`relayops.codecs.srl` -- legacy warehouse ``.srl`` receipt lines
  (``clinic-intake.md``).
"""

from .frames import (
    MAGIC as FRAME_MAGIC,
    Frame,
    FrameAssembler,
    FrameConflict,
    IncompleteFrames,
    encode_frame,
    frame_message,
    chunk_payload,
    iter_frames,
    parse_frame_at,
    assemble_stream,
    PersistentInbox,
)
from .platen import (
    MODE_IN_BOX,
    MODE_SPLIT_OUT,
    MODE_TAKEN,
    PlatenRecord,
    encode_platen,
    parse_platen_dump,
)
from .coldmedia import (
    COLD_MAGIC,
    ColdRecord,
    encode_cold_record,
    parse_cold_media,
    generation_ranges,
    merge_ranges,
    ranges_cover,
)
from .srl import (
    OP_CORRECT,
    OP_RECEIVE,
    OP_RETURN,
    OP_TAKEOVER,
    SrlEntry,
    SrlCrcError,
    encode_srl_line,
    parse_srl,
    parse_srl_file,
    append_srl_line,
)

__all__ = [
    "FRAME_MAGIC", "Frame", "FrameAssembler", "FrameConflict",
    "IncompleteFrames", "encode_frame", "frame_message", "chunk_payload",
    "iter_frames", "parse_frame_at",
    "assemble_stream", "PersistentInbox",
    "MODE_IN_BOX", "MODE_SPLIT_OUT", "MODE_TAKEN", "PlatenRecord",
    "encode_platen", "parse_platen_dump",
    "COLD_MAGIC", "ColdRecord", "encode_cold_record", "parse_cold_media",
    "generation_ranges", "merge_ranges", "ranges_cover",
    "OP_CORRECT", "OP_RECEIVE", "OP_RETURN", "OP_TAKEOVER", "SrlEntry",
    "SrlCrcError", "encode_srl_line", "parse_srl", "parse_srl_file",
    "append_srl_line",
]
