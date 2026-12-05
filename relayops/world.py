"""Load the synthetic joint-debug materials into a :class:`World`.

Everything under ``fixtures/`` is read-only input evidence.  The loader:

* verifies the three signed route envelopes against ``field-issuer.pub``
  and ``envelope-index.json``;
* reassembles ``frames.bin`` flows (CRC per frame, duplicate part 0);
* parses the two platen dumps and the cold relay media and the legacy SRL;
* actually executes the four existing ``compat/`` readers as subprocesses so
  the new package interoperates with them rather than duplicating them.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .codecs import (
    assemble_stream,
    parse_cold_media,
    parse_platen_dump,
    parse_srl_file,
)
from .crypto_ed25519 import load_public_key
from .envelope import VerifiedEnvelope, load_verified_envelope


def load_json(path: str | Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


@dataclass
class CompatOutputs:
    available: bool = True
    check_delivery: dict[str, dict] = field(default_factory=dict)
    legacy_pickup: list[dict] = field(default_factory=list)
    old_relay_reader: dict = field(default_factory=dict)
    warehouse_receipt: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)

    def as_checks(self) -> list[dict]:
        return [
            {"reader": "compat/check_delivery.py", "ok": not self.errors or
             all("check_delivery" not in e for e in self.errors),
             "routes": sorted(self.check_delivery)},
            {"reader": "compat/legacy_pickup.py", "ok": len(self.legacy_pickup) > 0,
             "events": len(self.legacy_pickup)},
            {"reader": "compat/old_relay_reader.py",
             "ok": bool(self.old_relay_reader),
             "ranges": self.old_relay_reader.get("readable_ranges")},
            {"reader": "compat/warehouse_receipt.py",
             "ok": len(self.warehouse_receipt) > 0,
             "entries": len(self.warehouse_receipt)},
        ]


def _run_python_script(script: Path, *args: str) -> tuple[int, str, str, list[str]]:
    cmd = [sys.executable, "-I", str(script), *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr, cmd


def run_compat_readers(repo_root: Path, fixtures: Path) -> CompatOutputs:
    out = CompatOutputs()
    if shutil.which("openssl") is None:
        out.available = False
        out.errors.append("openssl not found; compat signature reader skipped")
        return out
    compat = repo_root / "compat"

    # 1) Independent counter signature reader, one call per envelope.
    pub = fixtures / "field-issuer.pub"
    for index_entry in load_json(fixtures / "envelope-index.json"):
        route = index_entry["route"]
        bin_path = fixtures / "envelopes" / f"{route}.bin"
        rc, stdout, stderr, cmd = _run_python_script(
            compat / "check_delivery.py", str(bin_path), str(pub))
        out.commands.append(" ".join(cmd))
        if rc != 0:
            out.errors.append(f"check_delivery {route}: {stderr.strip()}")
            continue
        out.check_delivery[route] = json.loads(stdout.strip())

    # 2) Offline pickup roster reader.
    rc, stdout, stderr, cmd = _run_python_script(
        compat / "legacy_pickup.py", str(fixtures / "pickup-register.json"))
    out.commands.append(" ".join(cmd))
    if rc != 0:
        out.errors.append(f"legacy_pickup: {stderr.strip()}")
    else:
        out.legacy_pickup = json.loads(stdout.strip())

    # 3) Old replacement-vehicle cold media reader (reads sibling .json).
    rc, stdout, stderr, cmd = _run_python_script(
        compat / "old_relay_reader.py", str(fixtures / "old-relay-restart.bin"))
    out.commands.append(" ".join(cmd))
    if rc != 0:
        out.errors.append(f"old_relay_reader: {stderr.strip()}")
    else:
        out.old_relay_reader = json.loads(stdout.strip())

    # 4) Legacy warehouse e-receipt verification terminal.
    rc, stdout, stderr, cmd = _run_python_script(
        compat / "warehouse_receipt.py", str(fixtures / "intake-old.srl"))
    out.commands.append(" ".join(cmd))
    if rc != 0:
        out.errors.append(f"warehouse_receipt: {stderr.strip()}")
    else:
        out.warehouse_receipt = json.loads(stdout.strip())

    return out


@dataclass
class World:
    repo_root: Path
    fixtures: Path
    state_dir: Path
    material: dict
    field: dict
    contacts: dict
    road_side: dict
    beam: dict
    joint: dict
    followup: dict
    register: dict
    restart_meta: dict
    envelope_index: list[dict]
    issuer_public: bytes
    envelopes: dict[str, VerifiedEnvelope]
    frame_flows: dict
    frame_messages: dict[tuple, dict]
    tag_reads: list
    clinic_reads: list
    cold_records: list
    srl_entries: list
    compat: CompatOutputs

    def index_entry(self, route: str) -> dict | None:
        for entry in self.envelope_index:
            if entry["route"] == route:
                return entry
        return None

    def envelope(self, route: str) -> VerifiedEnvelope:
        return self.envelopes[route]


def load_world(repo_root: str | Path | None = None,
               fixtures_dir: str | Path | None = None,
               state_dir: str | Path | None = "state",
               run_compat: bool = True) -> World:
    repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[1]
    fixtures = Path(fixtures_dir) if fixtures_dir else repo_root / "fixtures"
    state = Path(state_dir)
    if not state.is_absolute():
        state = repo_root / state
    state.mkdir(parents=True, exist_ok=True)

    material = load_json(fixtures / "material.json")
    field = load_json(fixtures / "field.json")
    contacts = load_json(fixtures / "contacts.json")
    road_side = load_json(fixtures / "road-side-reports.json")
    beam = load_json(fixtures / "beam-reads.json")
    joint = load_json(fixtures / "joint-clinic.json")
    followup = load_json(fixtures / "clinic-followup-2.json")
    register = load_json(fixtures / "pickup-register.json")
    restart_meta = load_json(fixtures / "old-relay-restart.json")
    envelope_index = load_json(fixtures / "envelope-index.json")
    issuer_public = load_public_key(fixtures / "field-issuer.pub")

    envelopes: dict[str, VerifiedEnvelope] = {}
    for entry in envelope_index:
        route = entry["route"]
        env = load_verified_envelope(
            fixtures / "envelopes" / f"{route}.bin",
            fixtures / "envelopes" / f"{route}.sig",
            issuer_public, entry)
        envelopes[route] = env

    frame_data = (fixtures / "frames.bin").read_bytes()
    frame_flows = assemble_stream(frame_data)
    frame_messages: dict[tuple, dict] = {}
    for key, asm in frame_flows.items():
        if asm.complete:
            frame_messages[key] = asm.assemble_json()

    tag_reads = parse_platen_dump((fixtures / "tag-reader.bin").read_bytes())
    clinic_reads = parse_platen_dump((fixtures / "native-clinic.bin").read_bytes())
    cold_records = parse_cold_media((fixtures / "old-relay-restart.bin").read_bytes())
    srl_entries = parse_srl_file(fixtures / "intake-old.srl")

    compat = (run_compat_readers(repo_root, fixtures) if run_compat
              else CompatOutputs(available=False))

    return World(
        repo_root=repo_root, fixtures=fixtures, state_dir=state,
        material=material, field=field, contacts=contacts, road_side=road_side,
        beam=beam,
        joint=joint, followup=followup, register=register,
        restart_meta=restart_meta, envelope_index=envelope_index,
        issuer_public=issuer_public, envelopes=envelopes,
        frame_flows=frame_flows, frame_messages=frame_messages,
        tag_reads=tag_reads, clinic_reads=clinic_reads,
        cold_records=cold_records, srl_entries=srl_entries, compat=compat)
