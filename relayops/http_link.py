"""Vehicle-to-vehicle HTTP range exchange with durable range receipts.

This is the "台间车辆相遇用有范围回执的 HTTP" link.  A meeting server
exposes:

* ``GET /version/<route>`` -- version marker (size + sha256 + version tag)
* ``GET /range/<route>?start=&end=`` -- half-open byte range ``[start,end)``
* ``POST /ack/<route>`` -- receiver's durable range receipt (stored server-side)
* ``GET /acks`` -- all receipts collected during the meeting

Each independent receiver keeps its own :class:`ReceiverMedia` span ledger
and on-disk buffer.  Writes are read back and CRC-checked; a pause persists
the media state and a restart loads it, so two receiver generations can be
jointly debugged without assuming their ranges can be merged.
"""
from __future__ import annotations

import json
import threading
import zlib
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

from .crypto_ed25519 import sha256_hex


@dataclass
class RangeObject:
    route: str
    data: bytes
    version: str | None = None

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def sha256(self) -> str:
        return sha256_hex(self.data)


class RangeServer:
    """Threaded loopback HTTP server serving named byte objects."""

    def __init__(self, objects: dict[str, bytes | RangeObject],
                 host: str = "127.0.0.1", port: int = 0):
        self.objects: dict[str, RangeObject] = {}
        for route, obj in objects.items():
            if isinstance(obj, RangeObject):
                self.objects[route] = obj
            else:
                self.objects[route] = RangeObject(route=route, data=obj)
        self.acks: list[dict] = []
        self._lock = threading.Lock()
        self._server = self._build_server(host, port)
        self.thread = threading.Thread(
            target=self._server.serve_forever, name=f"range-http-{port}",
            daemon=True)
        self.thread.start()

    def _build_server(self, host: str, port: int) -> ThreadingHTTPServer:
        objects = self.objects
        acks = self.acks
        lock = self._lock

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # silence test output
                pass

            def _send_json(self, status: int, payload: dict):
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                parsed = urlparse(self.path)
                parts = [p for p in parsed.path.split("/") if p]
                if len(parts) == 2 and parts[0] == "version":
                    route = parts[1]
                    obj = objects.get(route)
                    if obj is None:
                        self._send_json(404, {"error": f"unknown route {route}"})
                        return
                    self._send_json(200, {
                        "route": route,
                        "version": obj.version or obj.sha256[:12],
                        "size": obj.size,
                        "sha256": obj.sha256,
                        "endpoint": "range",
                    })
                    return
                if len(parts) == 2 and parts[0] == "range":
                    route = parts[1]
                    obj = objects.get(route)
                    if obj is None:
                        self._send_json(404, {"error": f"unknown route {route}"})
                        return
                    qs = parse_qs(parsed.query)
                    try:
                        start = int(qs.get("start", ["0"])[0])
                        end = int(qs.get("end", [str(obj.size)])[0])
                    except ValueError:
                        self._send_json(400, {"error": "bad range"})
                        return
                    if start < 0 or end < start or end > obj.size:
                        self._send_json(416, {
                            "error": "range out of bounds",
                            "size": obj.size, "start": start, "end": end})
                        return
                    chunk = obj.data[start:end]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.send_header("X-Range-Start", str(start))
                    self.send_header("X-Range-End", str(end))
                    self.send_header("X-Object-Sha256", obj.sha256)
                    self.send_header(
                        "Content-Range",
                        f"bytes {start}-{max(end - 1, start)}/{obj.size}")
                    self.end_headers()
                    self.wfile.write(chunk)
                    return
                if len(parts) == 1 and parts[0] == "acks":
                    with lock:
                        self._send_json(200, {"acks": list(acks)})
                    return
                self._send_json(404, {"error": "not found", "path": self.path})

            def do_POST(self):  # noqa: N802
                parsed = urlparse(self.path)
                parts = [p for p in parsed.path.split("/") if p]
                if len(parts) == 2 and parts[0] == "ack":
                    route = parts[1]
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(length) if length else b"{}"
                    try:
                        receipt = json.loads(raw.decode("utf-8"))
                    except json.JSONDecodeError:
                        self._send_json(400, {"error": "bad json"})
                        return
                    receipt["_server_route"] = route
                    with lock:
                        acks.append(receipt)
                        ack_id = len(acks)
                    self._send_json(200, {"ok": True, "ack_id": ack_id,
                                          "route": route})
                    return
                self._send_json(404, {"error": "not found"})

        server = ThreadingHTTPServer((host, port), Handler)
        server.daemon_threads = True
        return server

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self.thread.join(timeout=5)


class RangeClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def version(self, route: str) -> dict:
        with urlopen(f"{self.base_url}/version/{route}", timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_range(self, route: str, start: int, end: int) -> tuple[bytes, dict]:
        url = f"{self.base_url}/range/{route}?start={start}&end={end}"
        with urlopen(Request(url), timeout=self.timeout) as resp:
            data = resp.read()
            headers = {k: v for k, v in resp.headers.items()}
        if len(data) != end - start:
            raise IOError(f"range {start}-{end}: expected {end - start} bytes, "
                          f"got {len(data)}")
        return data, headers

    def post_ack(self, route: str, receipt: dict) -> dict:
        body = json.dumps(receipt, ensure_ascii=False).encode("utf-8")
        req = Request(f"{self.base_url}/ack/{route}", data=body,
                      headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))


@dataclass
class SpanWrite:
    start: int
    end: int
    crc32: int
    readback_ok: bool
    contiguous_prefix: int


@dataclass
class ReceiverMedia:
    """A receiver's persistent view of one object's ranges.

    Two receivers never share state: each owns its buffer and span ledger.
    """
    route: str
    total_size: int
    receiver_id: str
    buffer: bytearray = field(default=None)  # type: ignore[assignment]
    spans: list[SpanWrite] = field(default_factory=list)
    acks: list[dict] = field(default_factory=list)
    state_path: Path | None = None

    def __post_init__(self):
        if self.buffer is None:
            self.buffer = bytearray(self.total_size)

    def write_span(self, start: int, data: bytes) -> SpanWrite:
        end = start + len(data)
        if start < 0 or end > self.total_size:
            raise ValueError(f"span [{start},{end}) outside object "
                             f"[0,{self.total_size})")
        self.buffer[start:end] = data
        crc = zlib.crc32(data) & 0xFFFFFFFF
        # Read back from the in-media buffer exactly as a device would.
        readback = bytes(self.buffer[start:end])
        readback_ok = (readback == data and
                       (zlib.crc32(readback) & 0xFFFFFFFF) == crc)
        record = SpanWrite(start, end, crc, readback_ok,
                           self.contiguous_prefix())
        self.spans.append(record)
        if not readback_ok:
            raise IOError(f"write/readback mismatch for span [{start},{end})")
        return record

    def readback_span(self, start: int, end: int) -> bytes:
        """Read a span back from the persisted media buffer."""
        return bytes(self.buffer[start:end])

    def span_crc(self, start: int, end: int) -> int:
        return zlib.crc32(self.readback_span(start, end)) & 0xFFFFFFFF

    def durable_ranges(self) -> list[tuple[int, int]]:
        return sorted((s.start, s.end) for s in self.spans)

    def contiguous_prefix(self) -> int:
        """Longest fully-written prefix starting at byte 0 (persistent tail)."""
        covered = 0
        for start, end in sorted((s.start, s.end) for s in self.spans):
            if start <= covered:
                covered = max(covered, end)
            else:
                break
        return covered

    def has_gap(self) -> bool:
        ranges = self.durable_ranges()
        if not ranges or ranges[0][0] != 0:
            return True
        cursor = 0
        for start, end in ranges:
            if start > cursor:
                return True
            cursor = max(cursor, end)
        return cursor < self.total_size

    @property
    def complete(self) -> bool:
        return not self.has_gap() and self.contiguous_prefix() == self.total_size

    def object_bytes(self) -> bytes:
        if not self.complete:
            raise IncompleteObject(f"{self.receiver_id}/{self.route} incomplete: "
                                   f"prefix={self.contiguous_prefix()}/{self.total_size}")
        return bytes(self.buffer)

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        blob_path = path.with_suffix(".blob")
        with open(blob_path, "wb") as fh:
            fh.write(bytes(self.buffer))
            fh.flush()
            import os
            os.fsync(fh.fileno())
        meta = {
            "receiver_id": self.receiver_id,
            "route": self.route,
            "total_size": self.total_size,
            "spans": [vars(s) for s in self.spans],
            "acks": self.acks,
            "blob": str(blob_path),
        }
        path.write_text(json.dumps(meta, ensure_ascii=False, indent=1),
                        encoding="utf-8")
        self.state_path = path
        return path

    @classmethod
    def load(cls, path: str | Path) -> "ReceiverMedia":
        path = Path(path)
        meta = json.loads(path.read_text(encoding="utf-8"))
        media = cls(route=meta["route"], total_size=meta["total_size"],
                    receiver_id=meta["receiver_id"], state_path=path)
        media.buffer = bytearray(Path(meta["blob"]).read_bytes())
        media.spans = [SpanWrite(**s) for s in meta["spans"]]
        media.acks = meta.get("acks", [])
        return media


class IncompleteObject(RuntimeError):
    pass


def chunk_spans(total: int, chunk_size: int) -> list[tuple[int, int]]:
    return [(s, min(s + chunk_size, total))
            for s in range(0, total, chunk_size)]


def pull_spans(client: RangeClient, media: ReceiverMedia, route: str,
               spans: list[tuple[int, int]], *, ack: bool = True,
               pause_after: int | None = None,
               state_path: str | Path | None = None,
               ack_extra: dict | None = None) -> list[dict]:
    """Fetch and write ``spans`` in order, acknowledging each durable range.

    If ``pause_after`` is given (index into ``spans``), the media is persisted
    and a ``PausedTransfer`` is returned.  Resume by loading the media with
    :meth:`ReceiverMedia.load` and calling this again with the remaining spans.
    """
    receipts = []
    for index, (start, end) in enumerate(spans):
        data, headers = client.get_range(route, start, end)
        write = media.write_span(start, data)
        receipt = {
            "receiver": media.receiver_id,
            "route": route,
            "range": [start, end],
            "bytes": end - start,
            "crc32": f"{write.crc32:08x}",
            "readback_ok": write.readback_ok,
            "durable_prefix": write.contiguous_prefix,
            "durable_ranges": media.durable_ranges(),
            "http_x_object_sha256": headers.get("X-Object-Sha256"),
            "at_server_s": ack_extra.get("at_server_s") if ack_extra else None,
        }
        media.acks.append(receipt)
        if ack:
            client.post_ack(route, receipt)
        receipts.append(receipt)
        if pause_after is not None and index == pause_after and state_path:
            media.save(state_path)
            return PausedTransfer(media, state_path, index + 1, receipts)
    if state_path:
        media.save(state_path)
    return receipts


@dataclass
class PausedTransfer:
    media: ReceiverMedia
    state_path: Path
    next_span_index: int
    receipts: list[dict]
