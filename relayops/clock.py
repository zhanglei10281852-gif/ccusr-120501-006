"""Device clock bases and local<->server time mapping.

Fixtures give clock samples such as ``truck-4 clock_s:[27, 880]`` meaning
the device local clock reads 27 s while the server timeline is at 880 s, and
node clock samples as ``node_s:31`` with ``server_s:[720, 723]`` (a
synchronisation bracket).  Boot changes reset the local counter, so every
mapping is scoped to a ``(device, boot)`` epoch.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ClockMap:
    """Linear mapping server_time = local_time + offset (or two-point)."""
    device: str
    boot: int
    local_a: float
    server_a: float
    local_b: float | None = None
    server_b: float | None = None

    @property
    def offset(self) -> float:
        return self.server_a - self.local_a

    def server_at(self, local: float) -> float:
        if self.local_b is None or self.server_b is None:
            return local + self.offset
        slope = (self.server_b - self.server_a) / (self.local_b - self.local_a)
        return self.server_a + slope * (local - self.local_a)

    def local_at(self, server: float) -> float:
        if self.local_b is None or self.server_b is None:
            return server - self.offset
        slope = (self.server_b - self.server_a) / (self.local_b - self.local_a)
        return self.local_a + (server - self.server_a) / slope


def clock_map_from_pair(device: str, boot: int, pair: list[float]) -> ClockMap:
    """Build a map from a ``[local_s, server_s]`` pair."""
    return ClockMap(device=device, boot=boot, local_a=float(pair[0]),
                    server_a=float(pair[1]))


def sync_offset(device: str, boot: int, node_s: float,
                server_bracket: list[float]) -> dict:
    """Summarise a node clock sync sample with a server-time bracket."""
    lo, hi = float(server_bracket[0]), float(server_bracket[1])
    mid = (lo + hi) / 2.0
    return {
        "device": device,
        "boot": boot,
        "node_s": node_s,
        "server_bracket": [lo, hi],
        "offset_min": lo - node_s,
        "offset_max": hi - node_s,
        "offset_mid": mid - node_s,
    }
