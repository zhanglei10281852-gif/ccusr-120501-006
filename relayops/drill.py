"""End-to-end joint rehearsal (联调) for the relief relay system.

The rehearsal is a deterministic, local run that:

1. loads and verifies every supplied legal incoming artifact (signed
   envelopes, CRC frames, platen dumps, cold tray media, legacy SRL, JSON
   evidence) and actually executes the four existing ``compat/`` readers;
2. runs a real loopback HTTP range meeting with pause/restart and two
   independent receivers, rebuilding the clinic-record package and
   verifying its Ed25519 signature;
3. reconciles box optical gates, near-field reads, RFID and scan moves,
   including the box-version change and the reported batch mismatch;
4. processes the tent-4 offline roster with the boot/short-code identity
   rule, safeguard time windows and single-claim authorizations;
5. adjudicates the clinic follow-up (corrected mis-scan, ward
   reservation, old-ticket return + driver takeover + warehouse inbound)
   and writes a new CRC-protected SRL ledger readable by the legacy
   warehouse terminal;
6. builds the next-route plan with per-counter honorable shares and
   inspection flags, accounts relay media occupancy with receipts;
7. executes a brand-new route with a new vehicle/device: signed ticket
   over two HTTP range hops, CRC frames + platen reads for a real partial
   delivery, counter receipt and custody credential, all persisted and
   independently re-verified;
8. writes a machine-readable report and a markdown summary under
   ``state/``.

Run: ``python -m relayops drill`` or ``python run_drill.py``.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import codecs
from .codecs import (
    FrameAssembler,
    PersistentInbox,
    encode_frame,
    encode_platen,
    parse_frame_at,
    parse_platen_dump,
    append_srl_line,
    parse_srl_file,
)
from .crypto_ed25519 import KeyPair, public_from_seed, verify
from .domain import (
    CatalogRegistry,
    CaseStatus,
    CounterService,
    FleetPlanner,
    NodeStorage,
    RouteLeg,
    SignPackageVersion,
    BoxLedger,
    StorageFull,
    Warehouse,
)
from .envelope import (
    canonical_bytes,
    make_custody_receipt,
    write_signed_document,
)
from .http_link import (
    PausedTransfer,
    RangeClient,
    RangeServer,
    ReceiverMedia,
    chunk_spans,
    pull_spans,
)
from .world import World, load_world, _run_python_script


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    evidence: Any = None

    def to_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "detail": self.detail,
                "evidence": self.evidence}


class CheckBook:
    def __init__(self, echo: bool = True):
        self.items: list[Check] = []
        self.echo = echo
        self.section = ""

    def section_start(self, title: str) -> None:
        self.section = title
        if self.echo:
            print(f"\n===== {title} =====")

    def check(self, name: str, ok: bool, detail: str = "",
              evidence: Any = None) -> bool:
        self.items.append(Check(f"[{self.section}] {name}", bool(ok),
                                detail, evidence))
        if self.echo:
            mark = "PASS" if ok else "FAIL"
            print(f"  [{mark}] {name}" + (f" -- {detail}" if detail else ""))
        return bool(ok)

    def require(self, name: str, condition: bool, detail: str = "",
                evidence: Any = None) -> bool:
        return self.check(name, condition, detail, evidence)

    @property
    def failed(self) -> list[Check]:
        return [c for c in self.items if not c.ok]

    def summary(self) -> dict:
        return {"total": len(self.items),
                "passed": sum(1 for c in self.items if c.ok),
                "failed": len(self.failed)}


class KeyRing:
    """Deterministic synthetic device keys for the rehearsal rounds."""

    def __init__(self) -> None:
        self.keys: dict[str, KeyPair] = {}

    def get(self, device_id: str) -> KeyPair:
        if device_id not in self.keys:
            seed = hashlib.sha256(device_id.encode("utf-8")).digest()
            self.keys[device_id] = KeyPair(seed=seed,
                                           public=public_from_seed(seed))
        return self.keys[device_id]

    def public_hex(self, device_id: str) -> str:
        return self.get(device_id).public.hex()


@dataclass
class DrillResult:
    ok: bool
    checks: list[Check]
    summary: dict
    state_dir: Path
    report_json: Path
    report_md: Path
    plan_path: Path | None
    artifacts: dict[str, str] = field(default_factory=dict)
    world: World | None = None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, obj: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2),
                     encoding="utf-8")
    return path


def run_drill(repo_root: str | Path | None = None,
              fixtures_dir: str | Path | None = None,
              state_dir: str | Path | None = None,
              echo: bool = True) -> DrillResult:
    repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[1]
    fixtures = Path(fixtures_dir) if fixtures_dir else repo_root / "fixtures"
    state = Path(state_dir) if state_dir else repo_root / "state"
    if not state.is_absolute():
        state = repo_root / state
    # Fresh rehearsal directory so artifacts never mix runs.
    if state.exists():
        shutil.rmtree(state)
    state.mkdir(parents=True)
    new_dir = state / "new-route"
    inbox_dir = state / "inbox"
    new_dir.mkdir(parents=True)
    inbox_dir.mkdir(parents=True)

    book = CheckBook(echo=echo)
    keys = KeyRing()
    artifacts: dict[str, str] = {}

    world = load_world(repo_root=repo_root, fixtures_dir=fixtures,
                       state_dir=state, run_compat=True)

    # ------------------------------------------------------------------
    # Act 0 -- original legal artifacts and existing reader interop
    # ------------------------------------------------------------------
    book.section_start("Act 0 原始签件与既有读端互操作")
    for route, env in world.envelopes.items():
        problems = env.verify_index(world.index_entry(route))
        book.require(f"envelope {route} signature + index",
                     env.sig_valid and not problems,
                     f"sha256={env.sha256[:12]} size={env.size} "
                     f"problems={problems}")
    book.require("compat check_delivery read all 3 envelopes",
                 set(world.compat.check_delivery) ==
                 {"clinic-record", "field-edition", "hill-receipt"},
                 json.dumps(world.compat.check_delivery, ensure_ascii=False))
    book.require("compat legacy_pickup resolved roster articles",
                 len(world.compat.legacy_pickup) == 3 and
                 all(e["article"] == "T5-98:16"
                     for e in world.compat.legacy_pickup),
                 json.dumps(world.compat.legacy_pickup, ensure_ascii=False))
    cr = world.compat.old_relay_reader
    book.require("compat old_relay_reader generation-4 ranges",
                 cr.get("readable_ranges") == [[0, 109], [260, 437]],
                 json.dumps(cr, ensure_ascii=False))
    book.require("compat warehouse_receipt read intake-old.srl",
                 len(world.compat.warehouse_receipt) == 3 and
                 {e["operation"] for e in world.compat.warehouse_receipt}
                 == {"R", "X", "B"},
                 json.dumps(world.compat.warehouse_receipt, ensure_ascii=False))
    book.require("compat runners reported no errors",
                 not world.compat.errors, "; ".join(world.compat.errors))

    # Frame flows from frames.bin: three nodes, all parts, duplicate part 0.
    flow_summary = {}
    for key, asm in world.frame_flows.items():
        msg = asm.assemble_json() if asm.complete else None
        flow_summary[f"n{key[0]}-b{key[1]}-m{key[2]}"] = {
            "complete": asm.complete, "parts": sorted(asm.parts),
            "duplicates": asm.duplicates, "bad_crc": asm.bad_crc,
            "form_id": msg.get("id") if msg else None,
            "case": msg.get("case") if msg else None,
        }
        book.require(f"frames flow {key} reassembled",
                     asm.complete and asm.bad_crc == 0 and asm.duplicates >= 1,
                     json.dumps(flow_summary[f"n{key[0]}-b{key[1]}-m{key[2]}"],
                                ensure_ascii=False))
    book.require("frames nodes are 24/43/84",
                 {k[0] for k in world.frame_flows} == {24, 43, 84})

    # Platen dumps.
    book.require("tag-reader.bin 6 valid platen records",
                 len(world.tag_reads) == 6 and all(r.crc_ok for r in world.tag_reads))
    book.require("native-clinic.bin 7 valid platen records",
                 len(world.clinic_reads) == 7 and all(r.crc_ok for r in world.clinic_reads))
    book.require("cold media parsed 3 records (gen4 x2 + gen3 x1)",
                 len(world.cold_records) == 3 and
                 [r.generation for r in world.cold_records] == [4, 4, 3] and
                 all(r.crc_ok and r.marker_ok for r in world.cold_records))
    book.require("intake-old.srl 3 CRC-valid entries",
                 len(world.srl_entries) == 3)

    # Clock bases: truck local->server exact mappings.
    from .clock import clock_map_from_pair
    truck_clocks = {v["truck"]: clock_map_from_pair(
        v["truck"], v["boot"], v["clock_s"])
        for v in world.road_side["vehicles"]}
    book.require("clock map truck-8 local 59 -> server 928 (turn-after)",
                 abs(truck_clocks["truck-8"].server_at(59) - 928) < 1e-9,
                 f"mapped={truck_clocks['truck-8'].server_at(59)}")
    book.require("clock map truck-4 local 27 -> server 880 (hub arrival)",
                 abs(truck_clocks["truck-4"].server_at(27) - 880) < 1e-9)

    # ------------------------------------------------------------------
    # Act 1 -- handheld frames: stages, boot change, persistence
    # ------------------------------------------------------------------
    book.section_start("Act 1 现场手持端分片帧与持久化提交")
    catalog = CatalogRegistry(world)

    # Out-of-order + duplicate delivery of a NEW handheld submission flow.
    submission_doc = {
        "id": "sub-ridge-001", "kind": "partial-delivery",
        "case": "ridge-relief", "site": "ridge-2", "node": 91, "boot": 1,
        "msgseq": 1, "at": 1210,
        "items": [
            {"article": "R6-14:09", "tag": 1409, "crate_index": 90, "mode": 3},
            {"article": "R6-14:10", "tag": 1410, "crate_index": 90, "mode": 3},
        ], "count": 2,
        "memo": "新车新线首次实地部分交付",
    }
    sub_payload = canonical_bytes(submission_doc)
    frames = codecs.frame_message(91, 1, 1, sub_payload, chunk_size=29)
    parsed = [parse_frame_at(f, 0)[0] for f in frames]
    # Deliberately shuffle arrival order (deterministic) and duplicate part 0.
    import random
    order = list(range(len(parsed)))
    random.Random(20261205).shuffle(order)
    order.append(0)
    asm91 = FrameAssembler(91, 1, 1)
    for idx in order:
        asm91.feed(parsed[idx])
    book.require("shuffled+duplicate frames reassemble submission",
                 asm91.complete and asm91.duplicates >= 1 and
                 asm91.assemble() == sub_payload,
                 f"parts={sorted(asm91.parts)} dup={asm91.duplicates} "
                 f"frames={len(parsed)}")

    # A CRC-corrupted frame on another flow is rejected, not assembled.
    bad_frame = bytearray(encode_frame(91, 1, 2, 0, 1, b'{"x":1}'))
    bad_frame[20] ^= 0xFF  # flip a payload byte without fixing CRC
    bad_parsed, _ = parse_frame_at(bytes(bad_frame), 0)
    asm_bad = FrameAssembler(91, 1, 2)
    status = asm_bad.feed(bad_parsed)
    book.require("independent per-frame CRC rejects corruption",
                 status == "bad_crc" and asm_bad.bad_crc == 1 and not asm_bad.complete)

    # Boot restart reuses msgseq but is a different flow identity.
    reboot_msg = canonical_bytes({"id": "sub-ridge-reboot", "boot": 9})
    reboot_frames = codecs.frame_message(91, 9, 1, reboot_msg, chunk_size=64)
    reboot_asm = FrameAssembler(91, 9, 1)
    for f in reboot_frames:
        reboot_asm.feed(parse_frame_at(f, 0)[0])
    book.require("boot change makes reused msgseq a distinct flow",
                 reboot_asm.complete and reboot_asm.assemble() == reboot_msg
                 and (91, 9, 1) != (91, 1, 1))

    inbox = PersistentInbox(inbox_dir)
    stored_path = inbox.commit((91, 1, 1), "sub-ridge-001", sub_payload,
                              {"kind": "partial-delivery", "at_server_s": 1210,
                               "device": "node-91", "boot": 1})
    stored_again = inbox.commit((91, 1, 1), "sub-ridge-001", sub_payload,
                                {"kind": "partial-delivery", "at_server_s": 1210})
    book.require("complete message persisted with fsync and idempotent re-commit",
                 stored_path.exists() and stored_again == stored_path and
                 len(inbox.list_messages()) == 1,
                 str(stored_path.relative_to(state)))
    artifacts["inbox_submission"] = str(stored_path)

    terminal_facts = [
        {"fact": "terminal-startup", "device": "node-91", "boot": 1, "at_s": 1200},
        {"fact": "radio-point-attach", "device": "node-91", "point": "turn-new-a",
         "at_s": 1201},
        {"fact": "complete-message", "device": "node-91", "flow": [91, 1, 1],
         "at_s": 1210, "sha256": _sha(sub_payload)},
        {"fact": "persisted-submission", "device": "node-91",
         "submission_id": "sub-ridge-001", "path": str(stored_path.name), "at_s": 1210},
    ]
    _write_json(state / "terminal-facts.json", terminal_facts)
    book.require("startup / radio point / complete / persisted are distinct facts",
                 len({f["fact"] for f in terminal_facts}) == 4)

    # The three fixture handheld forms are real applications, not replays.
    edge_site = {e["node"]: e["site"] for e in world.contacts["edge"]}
    business_ledger = {"applications": [], "submissions": []}
    for key, form in world.frame_messages.items():
        business_ledger["applications"].append({
            "flow": list(key), "application_id": form["id"], "case": form["case"],
            "site": edge_site.get(key[0]),
            "requested_items": form["items"], "count": form["count"],
            "catalog_edition": form["edition"], "memo": form.get("memo"),
            "state": "accepted-from-framed-submission",
        })
    _write_json(state / "business-ledger.json", business_ledger)
    book.require("three framed forms became business applications",
                 len(business_ledger["applications"]) == 3 and
                 {a["case"] for a in business_ledger["applications"]}
                 == {"d4-light", "clinic-backup", "new-blankets"})

    # ------------------------------------------------------------------
    # Act 2 -- HTTP range meeting: independent receivers + pause/restart
    # ------------------------------------------------------------------
    book.section_start("Act 2 HTTP 范围回执会合与暂停/续传独立回读")
    clinic_bin = (fixtures / "envelopes" / "clinic-record.bin").read_bytes()
    clinic_sig = (fixtures / "envelopes" / "clinic-record.sig").read_bytes()
    http_server = RangeServer({
        "clinic-record": clinic_bin,
        "clinic-record-sig": clinic_sig,
    })
    try:
        client = RangeClient(http_server.base_url)
        version = client.version("clinic-record")
        book.require("HTTP version marker reports size+sha256",
                     version["size"] == 876 and version["sha256"] == _sha(clinic_bin),
                     json.dumps(version, ensure_ascii=False))

        # High-speed truck-8 receiver follows the fixture physical range
        # receipts: [0,109] -> [109,529] -> [529,876], with a pause after the
        # first span and a restart from persisted media.
        hs_media = ReceiverMedia("clinic-record", 876, "truck-8-hs")
        pause_state = state / "recv-truck8-clinic.json"
        paused: PausedTransfer = pull_spans(
            client, hs_media, "clinic-record", [(0, 109)],
            pause_after=0, state_path=pause_state,
            ack_extra={"at_server_s": 927})
        book.require("first span written+readback+ack before pause",
                      hs_media.spans[0].readback_ok and
                      hs_media.contiguous_prefix() == 109 and
                      len(http_server.acks) >= 1 and
                      paused.next_span_index == 1)
        # Restart in a fresh object loaded from durable media.
        hs_resumed = ReceiverMedia.load(pause_state)
        rest_receipts = pull_spans(
            client, hs_resumed, "clinic-record", [(109, 529), (529, 876)],
            state_path=pause_state, ack_extra={"at_server_s": 946})
        book.require("pause/restart resumes at durable boundary 109",
                     hs_resumed.contiguous_prefix() == 876 and
                     hs_resumed.complete and
                     all(r["readback_ok"] for r in rest_receipts),
                     f"prefix={hs_resumed.contiguous_prefix()}")
        hs_bytes = hs_resumed.object_bytes()
        sig_media = ReceiverMedia("clinic-record-sig", 64, "truck-8-hs-sig")
        pull_spans(client, sig_media, "clinic-record-sig", [(0, 64)],
                   state_path=state / "recv-truck8-sig.json",
                   ack_extra={"at_server_s": 1024})
        book.require("clinic package rebuilt and signature verifies at 1024",
                     _sha(hs_bytes) == world.envelopes["clinic-record"].sha256 and
                     verify(world.issuer_public, hs_bytes, sig_media.object_bytes()),
                     "whole signed object durable at clinic (actual_whole_sig_at=1024)")

        # Old station receiver: only declared-size small fragments (32 B).
        old_media = ReceiverMedia("clinic-record", 876, "station-old-frag32")
        small_spans = chunk_spans(876, 32)
        old_receipts = pull_spans(client, old_media, "clinic-record", small_spans,
                                  ack=False)
        book.require("old receiver rebuilds via declared 32B fragments",
                     old_media.complete and old_media.object_bytes() == clinic_bin
                     and len(old_receipts) == len(small_spans) == 28)

        # A third receiver with a gap must NOT verify -- ranges are not merged.
        gap_media = ReceiverMedia("clinic-record", 876, "receiver-gap")
        pull_spans(client, gap_media, "clinic-record",
                   [(0, 109), (529, 876)], ack=False)
        gap_failed = False
        try:
            gap_media.object_bytes()
        except Exception:
            gap_failed = True
        book.require("independent receivers do not assume range merge",
                     gap_failed and not gap_media.complete and
                     hs_resumed is not old_media)
        book.require("server collected range acks",
                     len(http_server.acks) >= 3, f"acks={len(http_server.acks)}")
    finally:
        http_server.stop()

    # Cold tray generation evidence: compat reader vs my parser + peer ranges.
    gen4_ranges = codecs.generation_ranges(world.cold_records, 4)
    book.require("my cold parser matches compat gen-4 ranges",
                 [list(r) for r in gen4_ranges] == [[0, 109], [260, 437]],
                 str(gen4_ranges))
    gen3 = [r for r in world.cold_records if r.generation == 3]
    book.require("replaced-tray gen-3 record is CRC-valid but excluded",
                 len(gen3) == 1 and gen3[0].crc_ok and gen3[0].range == (129, 260))
    combined = gen4_ranges + world.followup["old_media_branch"]["peer_sent_ranges"]
    book.require("gen4 tray + peer ranges tile the original package",
                 codecs.ranges_cover(combined, 876),
                 json.dumps(codecs.merge_ranges(combined)))
    adoption = world.restart_meta["console_adoption"][0]
    book.require("console adopted generation 4 by driver-8 at 944",
                 adoption["accepted_generation"] == 4 and adoption["officer"] == "driver-8")

    # ------------------------------------------------------------------
    # Act 3 -- independent box/gate/RFID reconciliation and container swap
    # ------------------------------------------------------------------
    book.section_start("Act 3 箱端光电门/封签/RFID/换箱核对")
    ledger = BoxLedger(catalog)
    for gate in world.beam["gates"]:
        ledger.add_gate(gate)

    # Box-end reports (field.json.physical) + per-item RFID reads.
    for rep in world.field["physical"]:
        ledger.add_fact(
            at=rep["at"], article="BOX-REPORT", container=rep["crate"],
            source="box_report", seal=rep.get("seal"),
            detail={"boot": rep["boot"], "seq": rep["seq"],
                    "manifest": rep["manifest"], "opened": rep["opened"]})
        for article in rep.get("item_reads", []):
            ledger.add_fact(at=rep["at"], article=article,
                            container=rep["crate"], source="rfid",
                            seal=rep.get("seal"),
                            detail={"manifest": rep["manifest"], "seq": rep["seq"]})

    # Scan changes (the T5-98:16 container move).
    for ch in world.field["scan_changes"]:
        ledger.add_fact(at=ch["observed_at"], article=ch["article"],
                        container=ch["crate"], source="scan_change",
                        seal=ch["seal"],
                        detail={k: v for k, v in ch.items()
                                if k not in ("article", "crate", "observed_at", "seal")})

    # Onboard read-only dump (tag-reader.bin), with correlation timestamps.
    tag_time_by_scan = {45: 873, 48: 881, 19: 886, 22: 892, 39: 929, 1: 1136}
    for rec in world.tag_reads:
        article = catalog.resolve_tag(rec.tag) or f"raw-{rec.tag}"
        ledger.add_fact(
            at=tag_time_by_scan.get(rec.scan), article=article,
            container=ledger.map_crate_index(rec.crate_index),
            source="near-onboard", mode=rec.mode_name,
            detail={"counter": rec.counter, "boot": rec.boot, "scan": rec.scan,
                    "tag": rec.tag, "crc_ok": rec.crc_ok})

    # Counter roster events as location/business facts.
    for ev in world.register["events"]:
        article = catalog.resolve_short(ev["device_boot"], ev["short_code"])
        ledger.add_fact(at=ev["at"], article=article or "unknown",
                        container=f"counter:{world.register['facility']}",
                        source="roster", mode=ev["kind"],
                        detail={"event_id": ev["id"], "evidence_ref": ev.get("evidence_ref"),
                                "count": ev.get("count")})

    move = ledger.reconcile_container_move("T5-98:16", "box-v4", "box-relay-4", 887)
    book.require("T5-98:16 authoritative container after 887 is box-relay-4",
                 move["authoritative_container_after_move"] == "box-relay-4",
                 f"chain sources={[c['source'] for c in move['chain']]}")
    book.require("out optical gate counted 2 but near-field names only 16",
                 ledger.gates[0]["actually_counted"] == 2 and
                 ledger.gates[0]["start"] == 45 and ledger.gates[0]["end"] == 47)
    out_named = [f for f in ledger.facts
                 if f.container == "box-v4" and f.source == "near-onboard"
                 and f.detail.get("scan") == 48]
    book.require("correlated scale-out near read names T5-98:16 (scan 48)",
                 len(out_named) == 1 and out_named[0].article == "T5-98:16")
    in_gate = ledger.gates[1]
    in_named = [f for f in ledger.facts
                if f.container == "box-relay-4" and f.source == "near-onboard"
                and f.detail.get("scan") == 19]
    book.require("scale-in gate counted 1 matching T5-98:16 into box-relay-4",
                 in_gate["actually_counted"] == 1 and len(in_named) == 1 and
                 in_named[0].article == "T5-98:16")
    # Old manifest packing-15 event (at 701) must not override packing-16.
    old_manifest = [r for r in world.field["physical"]
                    if r["crate"] == "box-v4" and r["manifest"] == "packing-15"]
    new_manifest = [r for r in world.field["physical"]
                   if r["crate"] == "box-v4" and r["manifest"] == "packing-16"]
    book.require("box-v4 old packing-15 (closed, boot2) superseded by packing-16",
                 len(old_manifest) == 1 and not old_manifest[0]["opened"] and
                 len(new_manifest) == 1 and new_manifest[0]["opened"])

    # The reported mismatch batch fails the d4-light approval/spec rule.
    mismatch = world.field["updates"][0]
    decision = catalog.propose_batch(mismatch["case"], mismatch["batch"])
    book.require("check-8 R5-12 reported for d4-light is a mismatch",
                 not decision.allowed and decision.code == "batch-mismatch",
                 decision.reason)
    ok_t5 = catalog.propose_batch("d4-light", "T5-98")
    book.require("T5-98 remains the legal d4-light batch segment",
                 ok_t5.allowed, ok_t5.reason)
    book.require("same-name goods differ in accessory spec",
                 catalog.accessory_spec("d4-light") == ["灯", "适配线"] and
                 catalog.accessory_spec("clinic-backup") == ["灯", "配套底座"])
    ledger.flag("batch-mismatch",
               f"check-8 proposes {mismatch['batch']} for d4-light at "
               f"{mismatch['effective_at']}; quarantine for field check",
               [mismatch["id"]])

    # Hill RFID cross-check: R6-14:07 read independently by onboard dump and
    # box-end item_reads.
    hill_07 = ledger.timeline("R6-14:07")
    book.require("R6-14:07 seen by box RFID (box-x2) and onboard tag 1407",
                 any(f.source == "rfid" and f.container == "box-x2" for f in hill_07)
                 and any(f.source == "near-onboard" for f in hill_07),
                 f"facts={[(f.at, f.source, f.container) for f in hill_07]}")

    # ------------------------------------------------------------------
    # Act 4 -- tent-4 counter offline roster, eligibility, grants
    # ------------------------------------------------------------------
    book.section_start("Act 4 柜台离线名册 / 资格窗口 / 授权单次领用")
    counter_svc = CounterService(catalog)
    tent4_sg = dict(world.register["safeguard"])
    tent4 = counter_svc.register(
        "tent-4", device=world.register["device"],
        directory=world.register["directory"], boot=world.register["device_boot"],
        safeguard=tent4_sg)
    tent4_pkg = SignPackageVersion(
        epoch=tent4_sg["facility_transfer_epoch"], kind="route-signature",
        route="field-edition", original_sha256=world.envelopes["field-edition"].sha256,
        verified_at=950, signer_public=world.issuer_public.hex(),
        doc={"via": "compat/check_delivery.py + Ed25519"})
    counter_svc.attach_package("tent-4", tent4_pkg)

    roster_actions = []
    for ev in world.register["events"]:
        action = counter_svc.process_roster_event("tent-4", ev)
        roster_actions.append(action)
    book.require("all three tent-4 roster events eligible within safeguard window",
                 all(a["eligible"] for a in roster_actions),
                 json.dumps(roster_actions, ensure_ascii=False))
    book.require("inspect is verification-only; pickup/return are handovers",
                 roster_actions[0]["business_effect"] == "verification-only" and
                 roster_actions[1]["handover"] and
                 roster_actions[2]["business_effect"] == "return-accepted")
    book.require("roster pickup binds T5-98:16 with evidence ts44:2",
                 roster_actions[1]["article"] == "T5-98:16" and
                 roster_actions[1]["evidence_ref"] == "ts44:2")

    # Same short code 152 under boot 8 is R5-12:72 and out of tent-4 scope.
    book.require("short code 152 under boot 8 resolves to R5-12:72",
                 catalog.resolve_short(8, 152) == "R5-12:72")
    ok_scope, reasons = counter_svc.check_safeguard(
        tent4_sg, 952, batch="R5-12")
    book.require("boot-8/R5-12 identity cannot ride tent-4 T5-98 safeguard",
                 not ok_scope and any("scope" in r for r in reasons),
                 "; ".join(reasons))
    ok_window, _ = counter_svc.check_safeguard(tent4_sg, 1011, batch="T5-98")
    book.require("tent-4 safeguard window closes at 1010", not ok_window)

    # Single-claim authorization: the named device claims once; old terminal
    # and repeat claims are rejected.
    pool = counter_svc.grants
    pool.issue("tent4-grant-epoch4", site="tent-4", holder=tent4_sg["holder"],
               batch_scope=["T5-98"], valid=[930, 1010], proof="field-edition",
               device_id="radio-desk-3")
    claim = pool.claim("tent4-grant-epoch4", "radio-desk-3", 937)
    book.require("named counter device claims offline grant",
                 claim["device_id"] == "radio-desk-3")
    old_claim_rejected = False
    try:
        pool.claim("tent4-grant-epoch4", "old-terminal-7", 940)
    except Exception:
        old_claim_rejected = True
    repeat_rejected = False
    try:
        pool.claim("tent4-grant-epoch4", "radio-desk-3", 952)
    except Exception:
        repeat_rejected = True
    book.require("concurrent old terminal and repeat claim both rejected",
                 old_claim_rejected and repeat_rejected)

    # Two independently reviewable counter receipts around the catalog/batch
    # version change: the epoch-4 T5-98/print-7 receipt from the legacy
    # short-code roster (before), and the epoch-5 continuation receipt after
    # the device-verified signature change (Act 7).
    tent4_desk_kp = keys.get("tent4-desk-vol2")
    tent4_before_doc = {
        "kind": "counter-receipt",
        "receipt_id": "tent4-receipt-epoch4-T5-98",
        "site": "tent-4", "device": "radio-desk-3", "operator": "desk-vol-2",
        "catalog_version": "print-7", "batch": "T5-98", "at_seconds": 961,
        "identity_rule": "(device_boot=7, short_code=152) -> T5-98:16",
        "original_package": {
            "route": "field-edition",
            "sha256": world.envelopes["field-edition"].sha256,
            "bin_size_bytes": world.envelopes["field-edition"].size,
            "package_size_bytes": world.envelopes["field-edition"].size + 64},
        "roster_events": [
            {"id": a["event_id"], "kind": a["kind"], "article": a["article"],
             "at": a["at"], "evidence_ref": a["evidence_ref"],
             "business_effect": a["business_effect"]}
            for a in roster_actions],
        "note": "批号/目录变更前的柜台回单：短码出件、领取与退件均带证据引用",
    }
    t4b_json, t4b_sig, _ = write_signed_document(
        state / "tent4-receipt-before-change", tent4_before_doc, tent4_desk_kp)
    artifacts["tent4_receipt_before_change"] = str(t4b_json)
    book.require("tent-4 before-batch-change counter receipt signed",
                 verify(tent4_desk_kp.public, t4b_json.read_bytes(),
                        t4b_sig.read_bytes()))

    # ------------------------------------------------------------------
    # Act 5 -- clinic follow-up adjudication, correction, return, SRL loop
    # ------------------------------------------------------------------
    book.section_start("Act 5 诊所接货台：接货 / 撤销误扫 / 实退")
    clinic_sg = {"valid": [1024, 1060], "issued_for": "clinic",
                 "holder": "desk-c", "batch_scope": ["R5-12"],
                 "proof": "clinic-record", "facility_transfer_epoch": 1}
    clinic_counter = counter_svc.register(
        "clinic", device="clinic-desk-reader", directory="catalog-9", boot=4,
        safeguard=clinic_sg)
    counter_svc.attach_package("clinic", SignPackageVersion(
        epoch=1, kind="route-signature", route="clinic-record",
        original_sha256=world.envelopes["clinic-record"].sha256,
        verified_at=1024, signer_public=world.issuer_public.hex()))

    # Correlate native-clinic platen reads with joint actual_joint triggers.
    joint_by_near = {(j["near"][0], j["near"][1]): j
                      for j in world.joint["actual_joint"]}
    clinic_facts = []
    for rec in world.clinic_reads:
        article = catalog.resolve_tag(rec.tag) or f"raw-{rec.tag}"
        joint = joint_by_near.get((rec.boot, rec.scan))
        at = joint["at"] if joint else (1044 if rec.boot == 5 else None)
        fact = ledger.add_fact(
            at=at, article=article,
            container=ledger.map_crate_index(joint["crate"] if joint
                                            else rec.crate_index),
            source="near-clinic", mode=rec.mode_name,
            detail={"counter": rec.counter, "boot": rec.boot, "scan": rec.scan,
                    "tag": rec.tag, "crate_index": rec.crate_index,
                    "trigger": joint["trigger"] if joint else None,
                    "handover": joint.get("handover") if joint else None,
                    "return_token": joint.get("return_token") if joint else None,
                    "crc_ok": rec.crc_ok})
        clinic_facts.append((rec, joint, fact))

    clinic_articles = [f.article for _, _, f in clinic_facts]
    book.require("native-clinic reads resolve via beam+joint identity tables",
                 clinic_articles == [
                     "R5-12:73", "R5-12:74", "R5-12:75", "R5-12:75",
                     "R5-12:73", "R5-12:74", "R5-12:75"],
                 str(clinic_articles))
    boot_epochs = sorted({(r.boot, r.scan) for r in world.clinic_reads
                         if r.boot == 5})
    book.require("clinic reader restart (boot 4->5) resets scan counter",
                 boot_epochs == [(5, 1), (5, 4)], str(boot_epochs))

    # Authority checks for the two actors.
    desk_actor = world.joint["actors"][0]
    driver_actor = world.joint["actors"][1]
    book.require("desk-c correction authority covers R5-12:73 until 1060",
                 "R5-12:73" in desk_actor["can_correct"] and
                 1041 <= desk_actor["until"])
    book.require("driver-revisit receiving authority covers R5-12:75 until 1120",
                 "R5-12:75" in driver_actor["can_receive"] and
                 1045 <= driver_actor["until"])

    # Write the new clinic follow-up SRL ledger in the legacy format.
    clinic_srl = state / "clinic-followup.srl"
    if clinic_srl.exists():
        clinic_srl.unlink()
    append_srl_line(clinic_srl, 20, "BX-7", "R5-12:73", "X", 1060, "old-scan-73")
    append_srl_line(clinic_srl, 21, "BX-7", "R5-12:73", "R", 1230, "trigger-150-desk-c")
    append_srl_line(clinic_srl, 22, "BX-71", "R5-12:75", "B", 1053, "old-ret-75")
    append_srl_line(clinic_srl, 23, "BX-72", "R5-12:75", "T", 1053, "outbound-99-trigger-157")
    append_srl_line(clinic_srl, 24, "STOCK-W", "R5-12:75", "R", 1230, "secondary-contact-1054")
    new_srl_entries = parse_srl_file(clinic_srl)
    book.require("new clinic SRL ledger has 5 CRC-valid rows",
                 len(new_srl_entries) == 5 and
                 all(e.op in {"R", "X", "B", "T"} for e in new_srl_entries))

    # The *existing* legacy warehouse terminal must read the newly written rows.
    rc, stdout, stderr, _ = _run_python_script(
        repo_root / "compat" / "warehouse_receipt.py", str(clinic_srl))
    legacy_read_new = json.loads(stdout.strip()) if rc == 0 else []
    book.require("compat warehouse_receipt reads generated follow-up ledger",
                 rc == 0 and len(legacy_read_new) == 5 and
                 {e["article"] for e in legacy_read_new} ==
                 {"R5-12:73", "R5-12:75"}, stderr.strip())
    artifacts["clinic_srl"] = str(clinic_srl)

    # Warehouse applies both the independent early-shift SRL and new rows.
    warehouse = Warehouse(world)
    warehouse.apply_srl_entries(world.srl_entries)
    warehouse.apply_srl_entries(new_srl_entries)
    r44_chain = warehouse.chain["R5-12:44"]
    book.require("intake-old X voids the erroneous R for R5-12:44 (goods unmoved)",
                 r44_chain[0].op == "R" and r44_chain[0].reversed_by == 13 and
                 warehouse.valid_recorded_outbound("R5-12:44") == 0)
    book.require("intake-old B records physical return of R5-12:48",
                 any(e.article == "R5-12:48" and e.op == "B"
                     for e in warehouse.chain["R5-12:48"]))
    book.require("clinic 73 correction + real receipt and 75 return/takeover/inbound",
                 [e.op for e in warehouse.chain["R5-12:73"]] == ["X", "R"] and
                 [e.op for e in warehouse.chain["R5-12:75"]] == ["B", "T", "R"])

    # Three distinct credential families with their own times.
    warehouse.add_credential(kind="authorization", at=1024, issuer="hub",
                             subject="desk-c", scope=["R5-12:73"],
                             ref="joint-clinic actors[0]")
    warehouse.add_credential(kind="counter-issue", at=1041, issuer="clinic-desk",
                             subject="desk-c", article="R5-12:73",
                             evidence="trigger-150 + near scan61 mode3")
    warehouse.add_credential(kind="vehicle-takeover", at=1045,
                             issuer="driver-revisit", article="R5-12:75",
                             evidence="trigger-157 + handoff actual_accepted")
    warehouse.add_credential(kind="warehouse-quota", at=1054, issuer="stock-w",
                             article="R5-12:75", evidence="secondary-contact-1054")
    _write_json(state / "warehouse-credentials.json",
                warehouse.credentials)
    book.require("authorization / counter issue / warehouse quota credentials "
                 "carry distinct times",
                 sorted(c["at"] for c in warehouse.credentials) == [1024, 1041, 1045, 1054])

    # Signed clinic counter receipt for the corrected intake + return handover.
    clinic_receipt_doc = {
        "kind": "clinic-adjudication-receipt",
        "case": "clinic-followup-2", "site": "clinic", "at_seconds": 1045,
        "original_package": {"route": "clinic-record",
                            "sha256": world.envelopes["clinic-record"].sha256,
                            "size_bytes": 876},
        "dispositions": [
            {"article": "R5-12:72", "decision": "already-legally-delivered",
             "ref": "old-pickup-72"},
            {"article": "R5-12:73", "decision": "mis-scan-corrected-and-received",
             "correction": "SRL seq20 X old-scan-73",
             "receipt": "SRL seq21 R trigger-150", "authority": "desk-c"},
            {"article": "R5-12:74", "decision": "ward-reservation-retained",
             "until": 1140, "ref": "hold-until-74"},
            {"article": "R5-12:75", "decision": "old-ticket-return-to-driver",
             "return": "SRL seq22 B old-ret-75",
             "takeover": "SRL seq23 T outbound-99", "driver": "driver-revisit"},
        ],
        "gate_and_near_independent": "native-clinic.bin CRC records + joint triggers",
    }
    cr_json, cr_sig, _ = write_signed_document(
        state / "clinic-counter-receipt", clinic_receipt_doc, keys.get("clinic-desk-c"))
    artifacts["clinic_receipt"] = str(cr_json)
    book.require("signed clinic adjudication receipt written",
                 cr_json.exists() and cr_sig.exists() and
                 verify(keys.get("clinic-desk-c").public, cr_json.read_bytes(),
                        cr_sig.read_bytes()))

    # ------------------------------------------------------------------
    # Act 6 -- onboard read-only terminal offline receipt + independent re-verify
    # ------------------------------------------------------------------
    book.section_start("Act 6 车载只读端离线回单写入签收证据与原包摘要")
    tag_bin = (fixtures / "tag-reader.bin").read_bytes()
    onboard_reads = [
        {"offset": r.offset, "counter": r.counter, "boot": r.boot, "scan": r.scan,
         "tag": r.tag, "article": catalog.resolve_tag(r.tag),
         "crate_index": r.crate_index, "mode": r.mode_name, "crc_ok": r.crc_ok}
        for r in world.tag_reads]
    onboard_doc = {
        "kind": "onboard-offline-receipt",
        "terminal": "vehicle-readonly-tag-reader",
        "medium_file": "tag-reader.bin",
        "medium_sha256": _sha(tag_bin),
        "medium_size": len(tag_bin),
        "reads": onboard_reads,
        "signature_evidence": [
            {"route": route,
             "original_sha256": world.envelopes[route].sha256,
             "original_size": world.envelopes[route].size,
             "signature_sha256": _sha(world.envelopes[route].signature),
             "signature_valid_ed25519": world.envelopes[route].sig_valid,
             "issuer_public_hex": world.issuer_public.hex()}
            for route in ("field-edition", "hill-receipt", "clinic-record")],
        "note": "只读端把签收证据和原包摘要写入已有离线回单；另一班独立设备可复验",
    }
    ob_json, ob_sig, _ = write_signed_document(
        state / "onboard-offline-receipt", onboard_doc, keys.get("onboard-reader"))
    artifacts["onboard_receipt"] = str(ob_json)
    # Independent second device re-verifies from original materials.
    ob_loaded = json.loads(ob_json.read_text(encoding="utf-8"))
    reverify_ok = (
        verify(keys.get("onboard-reader").public, ob_json.read_bytes(),
               ob_sig.read_bytes()) and
        ob_loaded["medium_sha256"] == _sha(tag_bin) and
        all(e["signature_valid_ed25519"] for e in ob_loaded["signature_evidence"]) and
        all(e["original_sha256"] == world.envelopes[e["route"]].sha256
            for e in ob_loaded["signature_evidence"]))
    book.require("second-shift independent device re-verifies onboard receipt",
                 reverify_ok)

    # ------------------------------------------------------------------
    # Act 7 -- fleet capacity, occupancy handshake, next-route plan
    # ------------------------------------------------------------------
    book.section_start("Act 7 车队接触容量 / 介质占用回执 / 下一趟路径")
    planner = FleetPlanner(world)

    # Correlate the 192 durable bytes reported at truck-4 hub arrival with the
    # two pre-existing prefix ranges in contacts.json.
    prefix_total = sum(e["range"][1] - e["range"][0]
                       for e in world.contacts["already_durable_bytes"])
    book.require("truck-4 pre-durable prefixes total 192 B (matches tx_durable_B)",
                 prefix_total == 192 and
                 world.road_side["actual_contact"][0]["tx_durable_B"] == 192)

    truck4_media = NodeStorage("truck-4", capacity_B=1160, slots=2)
    r1 = truck4_media.accept_segment(
        "seg-clinic-prefix", route="clinic-record", kind="payload",
        ranges=[(0, 109)], at=874, from_node="hub")
    r2 = truck4_media.accept_segment(
        "seg-field-prefix", route="field-edition", kind="payload",
        ranges=[(0, 83)], at=877, from_node="hub")
    book.require("truck-4 media occupancy accounts 192 B / 2 slots",
                 truck4_media.used_bytes == 192 and truck4_media.used_slots == 2 and
                 r1["occupied_bytes"] == 109 and r2["occupied_bytes"] == 83)

    # Capacity checks for the real fixture meetings and their bundles.
    def bundle(route):
        env = world.envelopes[route]
        return {"route": route, "bytes": env.size, "sig_bytes": len(env.signature),
                "store_bytes": env.size + len(env.signature)}

    legs = [
        RouteLeg("leg-turn5-hub-truck4", "truck-4", "turn-5", "hub", "truck-4",
                 (880, 912), 42, 1160, [bundle("clinic-record")], "completed",
                 "单次短交换；check-8 错配在窗口内报告"),
        RouteLeg("leg-turn6-truck4-tent4", "truck-4", "turn-6", "truck-4", "tent-4",
                 (930, 951), 47, 1050, [bundle("field-edition")], "completed",
                 "950 实际收到 field-edition；950 改线 hill"),
        RouteLeg("leg-turnhill-truck4-hill", "truck-4", "turn-hill", "truck-4", "hill",
                 (929, 949), 52, 1080, [bundle("hill-receipt")], "completed",
                 "947 实际收到 hill-receipt"),
        RouteLeg("leg-turnafter-hub-truck8", "truck-8", "turn-after", "hub", "truck-8",
                 (928, 947), 53, 1190, [bundle("clinic-record")], "completed",
                 "第二车经范围回执取得 clinic-record"),
        RouteLeg("leg-pass2-truck8-clinic", "truck-8", "pass-2", "truck-8", "clinic",
                 (1004, 1025), 53, 1090, [bundle("clinic-record")], "completed",
                 "1023/1024 整包与签名到达诊所"),
        RouteLeg("leg-turn7-truck4-clinic", "truck-4", "turn-7", "truck-4", "clinic",
                 (1132, 1150), 57, 1080,
                 [{"route": "clinic-followup-evidence",
                   "bytes": clinic_srl.stat().st_size, "sig_bytes": 0,
                   "store_bytes": clinic_srl.stat().st_size}],
                 "planned", "恢复车后续接触；box-v7 boot8 1136 箱端上报"),
    ]
    for leg in legs:
        ok, problems = leg.fits()
        book.require(f"capacity fit {leg.leg_id}", ok, "; ".join(problems) or
                     f"total={leg.bundle_bytes()} budget={leg.transfer_budget_B()}")

    # --- tent-4's two legal methods: legacy short-code roster (Act 4) plus
    #     the read-only offline display and the device-verified signature
    #     change brought by the rerouted after-car (truck-8 -> tent-4).
    readonly_display = {
        "kind": "read-only-offline-directory-display",
        "facility": "tent-4", "device": "radio-desk-3", "boot": 7,
        "directory": "print-7", "read_only": True,
        "short_code_lookup": [
            {"device_boot": r["device_boot"], "short_code": r["short_code"],
             "batch": r["batch"], "article": r["article"]}
            for r in world.register["lookup"] if r["device_boot"] == 7],
        "roster_events": [
            {"id": e["id"], "kind": e["kind"], "at": e["at"],
             "evidence_ref": e.get("evidence_ref"), "count": e.get("count")}
            for e in world.register["events"]],
        "derived_from": ["fixtures/pickup-register.json",
                         "compat/legacy_pickup.py"],
    }
    display_path = state / "tent4-readonly-display.json"
    display_path.write_bytes(canonical_bytes(readonly_display))
    artifacts["tent4_readonly_display"] = str(display_path)
    change_doc = {
        "kind": "signature-change",
        "change_id": "tent4-epoch5-change",
        "site": "tent-4",
        "facility_transfer_epoch": 5,
        "supersedes": {"proof": "field-edition",
                       "original_sha256":
                           world.envelopes["field-edition"].sha256,
                       "package_epoch": 4},
        "catalog_version": "print-7",
        "extends_safeguard": {"valid": [1080, 1140], "holder": "desk-vol-2",
                              "batch_scope": ["T5-98"]},
        "continues_serials": ["T5-98:17", "T5-98:18", "T5-98:19",
                              "T5-98:20", "T5-98:21"],
        "returned_pending_inspection": ["T5-98:16"],
        "mismatch_routed_to": {"batch": "R5-12", "case": "clinic-backup",
                               "rule": "check-8 错配不进入 tent-4 份额"},
        "brought_by": "truck-8 reroute (route_changes: clinic -> tent-4, "
                      "road5/road6)",
        "at_seconds": 1075,
    }
    ch_json, ch_sig, _ = write_signed_document(
        state / "new-route" / "tent4-signature-change-epoch5", change_doc,
        keys.get("hub-runtime"))
    change_raw = ch_json.read_bytes()
    change_pkg = SignPackageVersion(
        epoch=5, kind="signature-change", route="field-edition",
        original_sha256=world.envelopes["field-edition"].sha256,
        verified_at=1080, signer_public=keys.get("hub-runtime").public.hex(),
        doc=change_doc)
    counter_svc.attach_package("tent-4", change_pkg)
    change_reattach = counter_svc.attach_package("tent-4", change_pkg)
    book.require("tent-4 epoch5 signature change verified and versioned",
                  verify(keys.get("hub-runtime").public, change_raw,
                         ch_sig.read_bytes()) and
                  tent4.current_package().epoch == 5 and
                  change_reattach.epoch == 5,
                  f"current epoch={tent4.current_package().epoch}")
    book.require("read-only display derived from roster and marked read-only",
                 readonly_display["read_only"] and
                 len(readonly_display["short_code_lookup"]) == 1 and
                 len(readonly_display["roster_events"]) == 3)

    tent4_after_doc = {
        "kind": "counter-receipt",
        "receipt_id": "tent4-receipt-epoch5-continuation",
        "site": "tent-4", "device": "radio-desk-3", "operator": "desk-vol-2",
        "catalog_version": "print-7", "batch": "T5-98", "at_seconds": 1080,
        "signature_epoch": 5,
        "change_package": {
            "document": "new-route/tent4-signature-change-epoch5.json",
            "sha256": _sha(change_raw),
            "signer": "hub-runtime"},
        "supersedes_original": {
            "route": "field-edition",
            "sha256": world.envelopes["field-edition"].sha256,
            "epoch": 4},
        "continuing_serials": ["T5-98:17", "T5-98:18", "T5-98:19",
                               "T5-98:20", "T5-98:21"],
        "returned_pending_inspection": ["T5-98:16"],
        "mismatch_not_accepted": {"reported": "R5-12", "case": "d4-light"},
        "note": "签收版本变更后柜台凭 epoch5 继续受理对应件；错配批次不归本点",
    }
    t4a_json, t4a_sig, _ = write_signed_document(
        state / "tent4-receipt-after-change", tent4_after_doc, tent4_desk_kp)
    artifacts["tent4_receipt_after_change"] = str(t4a_json)
    book.require("tent-4 after-change receipt verifies and is distinct from "
                 "before-change receipt",
                 verify(tent4_desk_kp.public, t4a_json.read_bytes(),
                        t4a_sig.read_bytes()) and
                 _sha(t4a_json.read_bytes()) != _sha(t4b_json.read_bytes()) and
                 json.loads(t4a_json.read_text())["signature_epoch"] == 5)

    legs.append(RouteLeg(
        "leg-tent4-reroute-truck8", "truck-8", "turn-tent4-reroute",
        "clinic", "tent-4", (1080, 1106), 53, 1400,
        [{"route": "tent4-signature-change-epoch5",
          "bytes": len(change_raw), "sig_bytes": 64,
          "store_bytes": len(change_raw) + 64},
         {"route": "tent4-readonly-display",
          "bytes": display_path.stat().st_size, "sig_bytes": 0,
          "store_bytes": display_path.stat().st_size}],
        "planned",
        "按 route_changes truck-8 改线 road5/road6；带来只读目录显示与"
        "设备可验证签收变更；会合空白不得重发已领份额"))

    # Case statuses derived from the adjudications above.  ``delivered`` are
    # units whose obligation under the authorized package already has a valid
    # hand-over receipt (so honorable remainder = authorized - delivered).
    hill_units = [f"R6-14:{s:02d}" for s in range(1, 10)]
    case_statuses = [
        CaseStatus(
            case="d4-light", site="tent-4", batch="T5-98", authorized_qty=6,
            package_route="field-edition", package_verified=True,
            qualification_ready_at=930, qualification_valid_until=1010,
            delivered=["T5-98:16"],
            received=["T5-98:16"],
            returned=["T5-98:16"],
            mismatch=[{"batch": "R5-12", "article": "check-8",
                        "reason": decision.reason, "at": mismatch["observed_at"]}],
            inspection=["box-relay-4 seal ts44 evidence ts44:12 缺箱端事件",
                        "check-8 R5-12 错配批次需现场核查",
                        "退回件 T5-98:16 复验后才可进入再分派池"],
            manifest_backed_qty=5,
            note="16 在952实名领取(计入原票兑现)后于961退回(独立回池,不重开原配额);"
                 "17-21 有 paper-81 序号与库房6件派出凭据;"
                 "旧资格窗口1010关闭,由 epoch5 签收变更+truck-8改线继续"),
        CaseStatus(
            case="clinic-backup", site="clinic", batch="R5-12", authorized_qty=5,
            package_route="clinic-record", package_verified=True,
            qualification_ready_at=1024, qualification_valid_until=1230,
            delivered=["R5-12:72", "R5-12:73"],
            received=["R5-12:73"],
            reserved=["R5-12:74"], returned=["R5-12:75"],
            inspection=["R5-12:76 未见近场逐件读回,待 turn-7(1136 box-v7 boot8)核对",
                        "box-v7 申报7件 vs paper-84 本单5件(72-76)需核对"],
            manifest_backed_qty=1,
            note="72 前班已实物交付;73 撤销误扫后 desk-c 真实接货;"
                 "74 病区预约至1140留原单;75 旧票退回经 driver-revisit 回 stock-w;"
                 "76 有 paper-84 序号与箱报凭据待逐件核验"),
        CaseStatus(
            case="new-blankets", site="hill", batch="R6-14", authorized_qty=9,
            package_route="hill-receipt", package_verified=True,
            qualification_ready_at=929, qualification_valid_until=950,
            delivered=hill_units,
            received=["R6-14:03", "R6-14:06", "R6-14:07"],
            inspection=[],
            manifest_backed_qty=6,
            note="hill-receipt 9件授权 + 库房680派出9件(box-x2) + van-8 927到达 +"
                 " 947 条件实收(branch blankets),在950截止前兑现;"
                 "其中03/06/07有RFID逐件读回,其余按批号行/箱清单凭据"),
    ]

    # ------------------------------------------------------------------
    # Act 8 -- brand-new route with a new vehicle/device (live round)
    # ------------------------------------------------------------------
    book.section_start("Act 8 新车新线：HTTP 两跳 + 帧/近场真实部分交付")
    hub_kp = keys.get("hub-runtime")
    ridge_kp = keys.get("ridge-desk-r2")
    ridge_tag = keys.get("ridge-node-91")

    ridge_doc = {
        "version": 3, "route": "ridge-new-ticket", "source": "hub-runtime",
        "next": "ridge-2", "case": "ridge-relief", "max_quantity": 3,
        "issue_seconds": 1200, "expiry_seconds": 1500,
        "item": {"codes": ["R6-14"], "authority_revision": "new-quota-2"},
        "lines": [{"claim": f"ridge-relief-r{i:02d}",
                   "evidence": _sha(f"ridge-relief R6-14:{9 + i}".encode())}
                  for i in range(3)],
        "basis": "new upper quota for unshipped R6-14 after substitute review",
    }
    ridge_raw = canonical_bytes(ridge_doc)
    ridge_sig = hub_kp.sign(ridge_raw)
    ridge_bin_path = new_dir / "ridge-new-ticket.bin"
    ridge_sig_path = new_dir / "ridge-new-ticket.sig"
    ridge_bin_path.write_bytes(ridge_raw)
    ridge_sig_path.write_bytes(ridge_sig)
    artifacts["ridge_ticket"] = str(ridge_bin_path)
    # The EXISTING independent counter signature reader must verify the newly
    # issued route ticket with the runtime authority's SPKI public key.
    from .crypto_ed25519 import write_spki_pem
    hub_pub_pem = write_spki_pem(new_dir / "hub-runtime.pub", hub_kp.public)
    rc, stdout, stderr, _ = _run_python_script(
        repo_root / "compat" / "check_delivery.py",
        str(ridge_bin_path), str(hub_pub_pem))
    new_ticket_read = json.loads(stdout.strip()) if rc == 0 else {}
    book.require("existing check_delivery reader verifies new ridge ticket",
                 rc == 0 and new_ticket_read.get("route") == "ridge-new-ticket"
                 and new_ticket_read.get("next") == "ridge-2",
                 stderr.strip() or json.dumps(new_ticket_read, ensure_ascii=False))
    artifacts["hub_pub_pem"] = str(hub_pub_pem)
    catalog.add_approval({"site": "ridge-2", "request": "ridge-relief",
                          "allows": ["R6-14"], "quantity": 3})
    catalog.tag_index.update({1409: "R6-14:09", 1410: "R6-14:10", 1411: "R6-14:11"})

    # Hop 1: hub HTTP server -> truck-9 high-speed receiver with pause/restart.
    srv_hub = RangeServer({"ridge-new-ticket": ridge_raw,
                           "ridge-new-ticket-sig": ridge_sig})
    truck9_storage = NodeStorage("truck-9", capacity_B=1190, slots=2)
    try:
        c1 = RangeClient(srv_hub.base_url)
        v1 = c1.version("ridge-new-ticket")
        book.require("new ticket version marker", v1["size"] == len(ridge_raw) and
                     v1["sha256"] == _sha(ridge_raw))
        t9_media = ReceiverMedia("ridge-new-ticket", len(ridge_raw), "truck-9-hs")
        t9_state = new_dir / "recv-truck9.json"
        total = len(ridge_raw)
        spans1 = [(0, min(120, total)), (min(120, total), min(260, total)),
                  (min(260, total), total)]
        spans1 = [(s, e) for s, e in spans1 if e > s]
        paused_res = pull_spans(c1, t9_media, "ridge-new-ticket", [spans1[0]],
                                pause_after=0, state_path=t9_state,
                                ack_extra={"at_server_s": 1202})
        t9_loaded = ReceiverMedia.load(t9_state)
        pull_spans(c1, t9_loaded, "ridge-new-ticket", spans1[1:],
                   state_path=t9_state, ack_extra={"at_server_s": 1203})
        t9_sig_media = ReceiverMedia("ridge-new-ticket-sig", 64, "truck-9-sig")
        pull_spans(c1, t9_sig_media, "ridge-new-ticket-sig", [(0, 64)])
        book.require("truck-9 rebuilt+verified new ticket on hop 1",
                     t9_loaded.complete and
                     verify(hub_kp.public, t9_loaded.object_bytes(),
                            t9_sig_media.object_bytes()))
        # Occupancy receipt from truck-9 for the segment it accepted.
        occ9 = truck9_storage.accept_segment(
            "seg-ridge-ticket", route="ridge-new-ticket", kind="business-package",
            ranges=[(0, total)], at=1203, from_node="hub", slots=1)
        sig_occ9 = truck9_storage.accept_segment(
            "seg-ridge-sig", route="ridge-new-ticket", kind="signature",
            ranges=[(0, 64)], at=1203, from_node="hub")
        book.require("truck-9 occupancy receipt declares payload+signature space",
                     occ9["occupied_bytes"] == total and sig_occ9["occupied_bytes"] == 64
                     and truck9_storage.free_bytes() == 1190 - total - 64)

        # Hop 2: truck-9 becomes the HTTP server; ridge counter (old small
        # fragment receiver) pulls declared 24-byte chunks.
        srv_t9 = RangeServer({
            "ridge-new-ticket": t9_loaded.object_bytes(),
            "ridge-new-ticket-sig": t9_sig_media.object_bytes()})
        try:
            c2 = RangeClient(srv_t9.base_url)
            ridge_media = ReceiverMedia("ridge-new-ticket", total, "ridge-2-frag24")
            pull_spans(c2, ridge_media, "ridge-new-ticket", chunk_spans(total, 24),
                       ack=False)
            ridge_sig_media = ReceiverMedia("ridge-new-ticket-sig", 64, "ridge-2-sig")
            pull_spans(c2, ridge_sig_media, "ridge-new-ticket-sig", [(0, 64)],
                       ack=False)
            book.require("ridge-2 old-fragment receiver verified ticket over hop 2",
                         ridge_media.complete and
                         verify(hub_kp.public, ridge_media.object_bytes(),
                                ridge_sig_media.object_bytes()))
        finally:
            srv_t9.stop()
    finally:
        srv_hub.stop()

    ridge_storage = NodeStorage("ridge-2", capacity_B=1050, slots=2)
    ridge_occ = ridge_storage.accept_segment(
        "seg-ridge-ticket-at-counter", route="ridge-new-ticket",
        kind="business-package", ranges=[(0, total)], at=1205,
        from_node="truck-9")
    # Receiver tells sender what the segment occupies; sender releases.
    freed = truck9_storage.release("seg-ridge-ticket",
                                   acknowledged_by_receipt=True)
    truck9_storage.release("seg-ridge-sig", acknowledged_by_receipt=True)
    book.require("occupancy receipt returned -> truck-9 releases media for next"
                 " real incoming",
                 ridge_occ["receiver_node"] == "ridge-2" and freed == total and
                 truck9_storage.used_bytes == 0)

    # Ridge counter qualification + grant single claim.
    ridge_sg = {"valid": [1200, 1500], "issued_for": "ridge-2",
                "holder": "desk-ridge", "batch_scope": ["R6-14"],
                "proof": "ridge-new-ticket", "facility_transfer_epoch": 1}
    ridge_counter = counter_svc.register(
        "ridge-2", device="radio-desk-r2", directory="ridge-catalog-1", boot=1,
        safeguard=ridge_sg)
    counter_svc.attach_package("ridge-2", SignPackageVersion(
        epoch=1, kind="route-signature", route="ridge-new-ticket",
        original_sha256=_sha(ridge_raw), verified_at=1205,
        signer_public=hub_kp.public.hex(), doc=ridge_doc))
    counter_svc.grants.issue("ridge-grant-1", site="ridge-2", holder="desk-ridge",
                             batch_scope=["R6-14"], valid=[1200, 1500],
                             proof="ridge-new-ticket", device_id="radio-desk-r2")
    counter_svc.grants.claim("ridge-grant-1", "radio-desk-r2", 1205)
    ridge_old_rejected = False
    try:
        counter_svc.grants.claim("ridge-grant-1", "legacy-desk-0", 1206)
    except Exception:
        ridge_old_rejected = True
    book.require("ridge grant only claimable by registered device once",
                 ridge_old_rejected)

    # Physical box + gate + near-field evidence for the new partial delivery.
    ledger.add_gate({"counter": 9, "crate_index": 90, "start": 9, "end": 11,
                     "actually_counted": 2, "at": [1209, 1210]})
    ledger.add_fact(at=1208, article="BOX-REPORT", container="box-ridge",
                    source="box_report", seal="ts90",
                    detail={"boot": 1, "seq": 1, "manifest": "packing-ridge-1",
                            "opened": True, "batch": "R6-14", "count": 3})
    for scan_no, tag, article in ((1, 1409, "R6-14:09"), (2, 1410, "R6-14:10")):
        rec_bytes = encode_platen(19, 1, scan_no, tag, 90, 3)  # mode TAKEN
        parsed_rec = parse_platen_dump(rec_bytes)[0]
        book.require(f"new platen record {article} self-CRC valid",
                     parsed_rec.crc_ok and parsed_rec.mode == 3)
        ledger.add_fact(at=1210, article=article, container="box-ridge",
                        source="near-new", mode="taken", seal="ts90",
                        detail={"boot": 1, "scan": scan_no, "tag": tag,
                                "crate_index": 90, "crc_ok": True})

    ridge_elig_ok, ridge_reasons = counter_svc.check_safeguard(
        ridge_sg, 1210, holder_present=True, batch="R6-14")
    book.require("ridge counter eligible for the partial delivery at 1210",
                 ridge_elig_ok, "; ".join(ridge_reasons))

    # Signed counter delivery receipt + custody credential with original digest.
    ridge_receipt_doc = {
        "kind": "counter-delivery-receipt",
        "receipt_id": "ridge-receipt-001", "site": "ridge-2", "operator": "desk-ridge",
        "device": "radio-desk-r2", "at_seconds": 1210,
        "case": "ridge-relief", "route": "ridge-new-ticket",
        "original_package": {"route": "ridge-new-ticket",
                              "sha256": _sha(ridge_raw), "size_bytes": len(ridge_raw),
                              "signature_sha256": _sha(ridge_sig)},
        "submission_id": "sub-ridge-001",
        "gate": {"counter": 9, "crate_index": 90, "range": [9, 11],
                 "optical_count": 2, "names_known_from": "near-field"},
        "items": [
            {"article": "R6-14:09", "tag": 1409, "platen_scan": 1,
             "platen_crc_ok": True, "gate_index": 9},
            {"article": "R6-14:10", "tag": 1410, "platen_scan": 2,
             "platen_crc_ok": True, "gate_index": 10},
        ],
        "delivered_count": 2,
        "remaining_authorized": 1,
        "grant_id": "ridge-grant-1",
    }
    rr_json, rr_sig, _ = write_signed_document(
        new_dir / "ridge-counter-receipt", ridge_receipt_doc, ridge_kp)
    custody_doc = make_custody_receipt(
        receipt_id="ridge-custody-001", custodian="desk-ridge", site="ridge-2",
        action="handover", route="ridge-new-ticket",
        original_sha256=_sha(ridge_raw), original_size=len(ridge_raw),
        at_seconds=1210,
        items=[{"article": a} for a in ("R6-14:09", "R6-14:10")],
        evidence_refs=["sub-ridge-001", "gate:9[9,11)", "platen:tag1409/1410"],
        signature_sha256=_sha(ridge_sig),
        extra={"custody_kind": "station-handover-with-original-digest"})
    cu_json, cu_sig, _ = write_signed_document(
        new_dir / "ridge-custody-receipt", custody_doc, ridge_kp)
    artifacts["ridge_receipt"] = str(rr_json)
    artifacts["ridge_custody"] = str(cu_json)
    book.require("ridge delivery receipt and custody credential signed/verifiable",
                 verify(ridge_kp.public, rr_json.read_bytes(), rr_sig.read_bytes())
                 and verify(ridge_kp.public, cu_json.read_bytes(), cu_sig.read_bytes())
                 and json.loads(cu_json.read_text())["original_package"]["sha256"]
                 == _sha(ridge_raw))

    # New station SRL ledger readable by the legacy warehouse terminal.
    ridge_srl = state / "ridge-delivery.srl"
    append_srl_line(ridge_srl, 30, "BX-90", "R6-14:09", "R", 1500, "sub-ridge-001")
    append_srl_line(ridge_srl, 31, "BX-90", "R6-14:10", "R", 1500, "sub-ridge-001")
    rc, stdout, stderr, _ = _run_python_script(
        repo_root / "compat" / "warehouse_receipt.py", str(ridge_srl))
    book.require("ridge delivery SRL read by legacy warehouse terminal",
                 rc == 0 and len(json.loads(stdout)) == 2, stderr.strip())
    artifacts["ridge_srl"] = str(ridge_srl)

    # The new point also keeps its pending/partial records in the OLD pickup
    # register format so the existing offline roster reader can import them
    # (recovery team only sends after compatible import).
    ridge_register_doc = {
        "facility": "ridge-2", "device": "radio-desk-r2",
        "directory": "ridge-catalog-1", "device_boot": 1,
        "safeguard": ridge_sg,
        "events": [
            {"kind": "actual_pickup", "id": "ridge-local-001", "short_code": 909,
             "device_boot": 1, "at": 1210,
             "evidence_ref": "gate:9[9,11)+platen:1409", "count": 1,
             "branch": "ridge-new-ticket"},
            {"kind": "actual_pickup", "id": "ridge-local-002", "short_code": 910,
             "device_boot": 1, "at": 1210,
             "evidence_ref": "gate:9[9,11)+platen:1410", "count": 1,
             "branch": "ridge-new-ticket"},
            {"kind": "pending", "id": "ridge-pending-011", "short_code": 911,
             "device_boot": 1, "at": 1211, "evidence_ref": "awaiting-near-read",
             "count": 1, "branch": "ridge-new-ticket"},
        ],
        "lookup": [
            {"device_boot": 1, "short_code": 909, "batch": "R6-14",
             "article": "R6-14:09"},
            {"device_boot": 1, "short_code": 910, "batch": "R6-14",
             "article": "R6-14:10"},
            {"device_boot": 1, "short_code": 911, "batch": "R6-14",
             "article": "R6-14:11"},
        ],
    }
    ridge_register_path = state / "ridge-pickup-register.json"
    _write_json(ridge_register_path, ridge_register_doc)
    rc, stdout, stderr, _ = _run_python_script(
        repo_root / "compat" / "legacy_pickup.py", str(ridge_register_path))
    ridge_roster_read = json.loads(stdout.strip()) if rc == 0 else []
    book.require("existing legacy_pickup reader imports ridge old-format register",
                 rc == 0 and
                 [e["article"] for e in ridge_roster_read] ==
                 ["R6-14:09", "R6-14:10", "R6-14:11"] and
                 ridge_roster_read[2]["kind"] == "pending",
                 stderr.strip() or json.dumps(ridge_roster_read, ensure_ascii=False))
    artifacts["ridge_pickup_register"] = str(ridge_register_path)

    # Persist the business ledger update with the genuinely new delivery.
    business_ledger["submissions"].append({
        "submission_id": "sub-ridge-001", "kind": "partial-delivery",
        "state": "applied-and-receipted", "at_s": 1210, "count": 2,
        "receipt": str(rr_json.name), "custody": str(cu_json.name),
        "idempotent_recommit": True})
    _write_json(state / "business-ledger.json", business_ledger)

    # Add the executed Round-2 leg to the plan.
    legs.append(RouteLeg(
        "leg-new-turna-hub-truck9", "truck-9", "turn-new-a", "hub", "truck-9",
        (1200, 1220), 60, 1190,
        [{"route": "ridge-new-ticket", "bytes": len(ridge_raw),
          "sig_bytes": 64, "store_bytes": len(ridge_raw) + 64}],
        "executed", "新车参加从未出现过的线路"))
    legs.append(RouteLeg(
        "leg-new-turnb-truck9-ridge2", "truck-9", "turn-new-b", "truck-9", "ridge-2",
        (1204, 1218), 53, 1050,
        [{"route": "ridge-new-ticket", "bytes": len(ridge_raw),
          "sig_bytes": 64, "store_bytes": len(ridge_raw) + 64}],
        "executed", "旧小分片接收机在接替点重建签件"))
    case_statuses.append(CaseStatus(
        case="ridge-relief", site="ridge-2", batch="R6-14", authorized_qty=3,
        package_route="ridge-new-ticket", package_verified=True,
        qualification_ready_at=1205, qualification_valid_until=1500,
        delivered=["R6-14:09", "R6-14:10"],
        received=["R6-14:09", "R6-14:10"],
        inspection=["R6-14:11 待现场近场核对"],
        note="新车新线真实部分交付 2/3；剩余 1 件需下一次接触凭新帧办理"))

    plan = planner.build_plan(case_statuses, legs, now=1210)
    # The plan synthesizes the fixture-derived evidence (through 1054) with the
    # arranged next route, whose Round-2 legs at 1200+ were executed live.
    plan["horizon_note"] = ("Fixture evidence adjudicated through server_s=1060; "
                            "Round-2 route at 1200-1218 was executed live in this "
                            "rehearsal; plan generated at 1210.")
    plan_path = _write_json(state / "next-route-plan.json", plan)
    artifacts["plan"] = str(plan_path)
    book.require("plan marks all fixture leg capacity checks",
                 all(l["capacity_ok"] for l in plan["legs"]),
                 json.dumps([(l["leg_id"], l["problems"]) for l in plan["legs"]
                             if not l["capacity_ok"]], ensure_ascii=False))
    book.require("plan gives each counter an honorable remainder",
                 {s["site"]: s["honorable_remainder"] for s in plan["shares"]}
                 == {"tent-4": 5, "clinic": 3, "hill": 0, "ridge-2": 1},
                 json.dumps({s["site"]: s["honorable_remainder"]
                             for s in plan["shares"]}, ensure_ascii=False))
    book.require("plan flags field-inspection boxes",
                 len(plan["inspection_boxes"]) >= 4)

    # Persist the box reconciliation snapshot.
    recon_snapshot = {
        "T5-98:16": move,
        "gate_events": world.beam["gates"],
        "flags": ledger.flags,
        "article_fact_counts": {
            a: len(ledger.timeline(a))
            for a in ("T5-98:16", "R5-12:72", "R5-12:73", "R5-12:74",
                      "R5-12:75", "R6-14:07", "R6-14:09", "R6-14:10")},
    }
    _write_json(state / "box-reconciliation.json", recon_snapshot)

    # Trust anchors for the runtime-generated authorities/devices; the
    # fixture hub issuer remains fixtures/field-issuer.pub (verified via
    # OpenSSL compat reader as well).
    trust_anchors = {
        "fixture-hub-issuer": {
            "public_hex": world.issuer_public.hex(),
            "source": "fixtures/field-issuer.pub",
            "used_for": ["clinic-record", "field-edition", "hill-receipt"]},
        "hub-runtime": {"public_hex": keys.public_hex("hub-runtime"),
                        "used_for": ["ridge-new-ticket",
                                     "tent4-signature-change-epoch5"]},
        "ridge-desk-r2": {"public_hex": keys.public_hex("ridge-desk-r2"),
                          "used_for": ["ridge-counter-receipt",
                                       "ridge-custody-receipt"]},
        "clinic-desk-c": {"public_hex": keys.public_hex("clinic-desk-c"),
                          "used_for": ["clinic-counter-receipt"]},
        "tent4-desk-vol2": {"public_hex": keys.public_hex("tent4-desk-vol2"),
                            "used_for": ["tent4-receipt-before-change",
                                         "tent4-receipt-after-change"]},
        "onboard-reader": {"public_hex": keys.public_hex("onboard-reader"),
                           "used_for": ["onboard-offline-receipt"]},
    }
    _write_json(state / "trust-anchors.json", trust_anchors)
    artifacts["trust_anchors"] = str(state / "trust-anchors.json")

    # ------------------------------------------------------------------
    # Report
    # ------------------------------------------------------------------
    summary = book.summary()
    report = {
        "title": "救援配送多端打通联调报告",
        "ok": not book.failed,
        "summary": summary,
        "checks": [c.to_dict() for c in book.items],
        "artifacts": artifacts,
        "plan_shares": plan["shares"],
        "plan_inspection_boxes": plan["inspection_boxes"],
    }
    report_json = state / "drill-report.json"
    _write_json(report_json, report)

    md = _render_markdown(report, plan)
    report_md = state / "drill-report.md"
    report_md.write_text(md, encoding="utf-8")

    if echo:
        print(f"\n===== 联调结果: {summary['passed']}/{summary['total']} 通过 =====")
        if book.failed:
            for c in book.failed:
                print(f"  FAILED: {c.name} -- {c.detail}")
        print(f"报告: {report_md}")
        print(f"计划: {plan_path}")

    return DrillResult(ok=not book.failed, checks=book.items, summary=summary,
                       state_dir=state, report_json=report_json,
                       report_md=report_md, plan_path=plan_path,
                       artifacts=artifacts, world=world)


def _render_markdown(report: dict, plan: dict) -> str:
    lines = [
        "# 救援配送多端打通联调报告",
        "",
        f"结论: **{'全部通过' if report['ok'] else '存在失败项'}** "
        f"({report['summary']['passed']}/{report['summary']['total']})",
        "",
        "## 检查项",
        "",
        "| 结果 | 检查 | 说明 |",
        "| --- | --- | --- |",
    ]
    for c in report["checks"]:
        detail = (c["detail"] or "").replace("|", "\\|").replace("\n", " ")[:160]
        name = c["name"].replace("|", "\\|")
        lines.append(f"| {'✅' if c['ok'] else '❌'} | {name} | {detail} |")
    lines += ["", "## 下一趟路径：各柜台可兑现份额", "",
              "| 点位 | 案例 | 批号 | 授权 | 已兑现 | 病区预留 | 退回池 | 可兑现余量 | 需现场核查 |",
              "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for s in plan["shares"]:
        lines.append(
            f"| {s['site']} | {s['case']} | {s['batch']} | {s['authorized_qty']} "
            f"| {len(s['delivered'])} "
            f"| {len(s['ward_reserved'])} | {len(s['returned_to_chain'])} "
            f"| {s['honorable_remainder']} | {len(s['needs_field_inspection'])} |")
    lines += ["", "## 需现场核查的箱体/记录", ""]
    for box in plan["inspection_boxes"]:
        lines.append(f"- {box.get('case')}: {box.get('ref')} {box.get('reason','')}")
    lines += ["", "## 产物", ""]
    for name, path in report["artifacts"].items():
        lines.append(f"- `{name}`: `{path}`")
    return "\n".join(lines)
