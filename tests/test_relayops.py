"""Tests for the relayops multi-end integration.

Run from the repository root exactly as the project README documents::

    python -m unittest discover -s tests -v

The existing ``test_material.py`` continues to validate the supplied binary
fixtures; this module validates the new Python打通 layer and the end-to-end
rehearsal.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from relayops.codecs import (  # noqa: E402
    FrameAssembler,
    append_srl_line,
    assemble_stream,
    encode_frame,
    frame_message,
    generation_ranges,
    merge_ranges,
    parse_cold_media,
    parse_frame_at,
    parse_platen_dump,
    parse_srl_file,
    ranges_cover,
)
from relayops.crypto_ed25519 import (  # noqa: E402
    load_public_key,
    sign,
    verify,
)
from relayops.domain import (  # noqa: E402
    CatalogRegistry,
    CounterService,
    NodeStorage,
    RouteLeg,
    Warehouse,
)
from relayops.http_link import (  # noqa: E402
    RangeClient,
    RangeServer,
    ReceiverMedia,
    chunk_spans,
    pull_spans,
)
from relayops.world import load_world  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures"


class TestFrameCodec(unittest.TestCase):
    def test_fixture_frames_three_flows_with_duplicate_part_zero(self):
        data = (FIXTURES / "frames.bin").read_bytes()
        flows = assemble_stream(data)
        self.assertEqual({k[0] for k in flows}, {24, 43, 84})
        for key, asm in flows.items():
            self.assertTrue(asm.complete, key)
            self.assertEqual(asm.bad_crc, 0)
            self.assertGreaterEqual(asm.duplicates, 1)  # repeated part 0
            form = asm.assemble_json()
            self.assertIn(form["case"],
                          {"d4-light", "clinic-backup", "new-blankets"})

    def test_frame_roundtrip_shuffled_and_crc(self):
        message = json.dumps({"hello": "救援", "n": 42}, ensure_ascii=False).encode()
        frames = frame_message(7, 3, 9, message, chunk_size=17)
        parsed = [parse_frame_at(f, 0)[0] for f in frames]
        order = list(reversed(range(len(parsed)))) + [0]
        asm = FrameAssembler(7, 3, 9)
        for i in order:
            asm.feed(parsed[i])
        self.assertTrue(asm.complete)
        self.assertEqual(asm.assemble(), message)
        self.assertGreaterEqual(asm.duplicates, 1)

    def test_bad_crc_frame_rejected(self):
        raw = bytearray(encode_frame(1, 1, 1, 0, 1, b"abc"))
        raw[16] ^= 0x01
        frame, _ = parse_frame_at(bytes(raw), 0)
        self.assertFalse(frame.crc_ok)
        asm = FrameAssembler(1, 1, 1)
        self.assertEqual(asm.feed(frame), "bad_crc")
        self.assertFalse(asm.complete)


class TestPlatenCodec(unittest.TestCase):
    def test_fixture_dumps(self):
        tag = parse_platen_dump((FIXTURES / "tag-reader.bin").read_bytes())
        clinic = parse_platen_dump((FIXTURES / "native-clinic.bin").read_bytes())
        self.assertEqual(len(tag), 6)
        self.assertEqual(len(clinic), 7)
        self.assertTrue(all(r.crc_ok for r in tag + clinic))
        identities = json.loads((FIXTURES / "beam-reads.json").read_text())
        joint = json.loads((FIXTURES / "joint-clinic.json").read_text())
        index = {i["raw"]: i["article"] for i in identities["identities"]}
        index.update({int(raw): article
                      for raw, article in joint["identities"].items()})
        self.assertEqual(index[tag[0].tag], "T5-98:16")
        self.assertEqual(index[clinic[0].tag], "R5-12:73")
        self.assertEqual(index[clinic[6].tag], "R5-12:75")

    def test_encode_decode_new_record(self):
        from relayops.codecs import encode_platen
        rec = parse_platen_dump(encode_platen(19, 1, 2, 1410, 90, 3))[0]
        self.assertTrue(rec.crc_ok)
        self.assertEqual((rec.counter, rec.boot, rec.scan, rec.tag,
                          rec.crate_index, rec.mode), (19, 1, 2, 1410, 90, 3))


class TestColdMediaAndSrl(unittest.TestCase):
    def test_cold_media_generation_filter_and_cover(self):
        records = parse_cold_media(
            (FIXTURES / "old-relay-restart.bin").read_bytes())
        self.assertEqual([r.generation for r in records], [4, 4, 3])
        self.assertTrue(all(r.crc_ok for r in records))
        gen4 = generation_ranges(records, 4)
        self.assertEqual(gen4, [(0, 109), (260, 437)])
        peer = [[109, 260], [437, 876]]
        self.assertTrue(ranges_cover(gen4 + peer, 876))
        self.assertEqual(merge_ranges(gen4 + peer),
                         [(0, 876)])

    def test_srl_fixture_and_writer_legacy_compatible(self):
        entries = parse_srl_file(FIXTURES / "intake-old.srl")
        self.assertEqual([e.seq for e in entries], [12, 13, 14])
        self.assertEqual([e.op for e in entries], ["R", "X", "B"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "new.srl"
            append_srl_line(path, 30, "BX-90", "R6-14:09", "R", 1500, "sub-1")
            append_srl_line(path, 31, "BX-90", "R6-14:10", "R", 1500, "sub-1")
            text = path.read_text(encoding="utf-8")
            self.assertEqual(len(text.splitlines()), 2)  # no blank lines
            # The exact legacy check: body|crc via rsplit.
            for line in text.splitlines():
                body, digest = line.rsplit("|", 1)
                self.assertEqual(f"{zlib.crc32(body.encode()) & 0xffffffff:08x}",
                                 digest)
            reloaded = parse_srl_file(path)
            self.assertEqual([e.article for e in reloaded],
                             ["R6-14:09", "R6-14:10"])


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector(self):
        pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(verify(pub, b"", sig))

    def test_fixture_envelope_signatures_and_tamper(self):
        pub = load_public_key(FIXTURES / "field-issuer.pub")
        for route in ("clinic-record", "field-edition", "hill-receipt"):
            raw = (FIXTURES / "envelopes" / f"{route}.bin").read_bytes()
            sig = (FIXTURES / "envelopes" / f"{route}.sig").read_bytes()
            self.assertTrue(verify(pub, raw, sig), route)
            self.assertFalse(verify(pub, raw + b" ", sig), route)

    def test_sign_and_verify_roundtrip(self):
        from relayops.crypto_ed25519 import public_from_seed
        seed = bytes(range(32))
        public = public_from_seed(seed)
        msg = "新车新线交付".encode()
        sig = sign(seed, msg)
        self.assertEqual(len(sig), 64)
        self.assertTrue(verify(public, msg, sig))
        self.assertFalse(verify(public, msg + b"x", sig))


class TestHttpRangeLink(unittest.TestCase):
    def test_version_ranges_pause_restart_and_independent_gap(self):
        payload = bytes((i * 7 + 3) & 0xFF for i in range(500))
        server = RangeServer({"obj": payload})
        state = Path(tempfile.mkdtemp())
        try:
            client = RangeClient(server.base_url)
            version = client.version("obj")
            self.assertEqual(version["size"], 500)

            media = ReceiverMedia("obj", 500, "recv-a")
            paused = pull_spans(client, media, "obj", [(0, 120)],
                                pause_after=0,
                                state_path=state / "a.json")
            self.assertEqual(paused.next_span_index, 1)
            resumed = ReceiverMedia.load(state / "a.json")
            pull_spans(client, resumed, "obj", [(120, 300), (300, 500)])
            self.assertTrue(resumed.complete)
            self.assertEqual(resumed.object_bytes(), payload)

            old = ReceiverMedia("obj", 500, "recv-old")
            pull_spans(client, old, "obj", chunk_spans(500, 16), ack=False)
            self.assertTrue(old.complete)
            self.assertEqual(old.object_bytes(), payload)

            gap = ReceiverMedia("obj", 500, "recv-gap")
            pull_spans(client, gap, "obj", [(0, 100), (400, 500)], ack=False)
            self.assertFalse(gap.complete)
            with self.assertRaises(Exception):
                gap.object_bytes()
            self.assertGreaterEqual(len(server.acks), 1)
        finally:
            server.stop()


class TestDomainRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.world = load_world(state_dir=tempfile.mkdtemp(), run_compat=False)
        cls.catalog = CatalogRegistry(cls.world)

    def test_short_code_boot_ambiguity_and_tag_identity(self):
        self.assertEqual(self.catalog.resolve_short(7, 152), "T5-98:16")
        self.assertEqual(self.catalog.resolve_short(8, 152), "R5-12:72")
        self.assertEqual(self.catalog.resolve_tag(9816), "T5-98:16")
        self.assertEqual(self.catalog.resolve_tag(1407), "R6-14:07")

    def test_substitute_policy_rejects_mismatch_accepts_approved(self):
        bad = self.catalog.propose_batch("d4-light", "R5-12")
        self.assertFalse(bad.allowed)
        self.assertEqual(bad.code, "batch-mismatch")
        good = self.catalog.propose_batch("d4-light", "T5-98")
        self.assertTrue(good.allowed)
        self.assertEqual(self.catalog.accessory_spec("d4-light"),
                         ["灯", "适配线"])
        self.assertEqual(self.catalog.accessory_spec("clinic-backup"),
                         ["灯", "配套底座"])

    def test_counter_safeguard_window_scope_and_single_claim(self):
        svc = CounterService(self.catalog)
        sg = {"valid": [930, 1010], "holder": "desk-vol-2",
              "batch_scope": ["T5-98"], "proof": "field-edition"}
        svc.register("tent-4", device="radio-desk-3", directory="print-7",
                     boot=7, safeguard=sg)
        ok, _ = svc.check_safeguard(sg, 952, batch="T5-98")
        self.assertTrue(ok)
        ok, reasons = svc.check_safeguard(sg, 952, batch="R5-12")
        self.assertFalse(ok)
        self.assertTrue(any("scope" in r for r in reasons))
        ok, _ = svc.check_safeguard(sg, 1011, batch="T5-98")
        self.assertFalse(ok)

        event = {"id": "local-637", "kind": "actual_pickup", "short_code": 152,
                 "device_boot": 7, "at": 952, "evidence_ref": "ts44:2",
                 "count": 1, "branch": "field-edition"}
        action = svc.process_roster_event("tent-4", event)
        self.assertTrue(action["eligible"])
        self.assertEqual(action["article"], "T5-98:16")
        self.assertTrue(action["handover"])

        pool = svc.grants
        pool.issue("g1", site="tent-4", holder="desk-vol-2",
                   batch_scope=["T5-98"], valid=[930, 1010],
                   proof="field-edition", device_id="radio-desk-3")
        pool.claim("g1", "radio-desk-3", 937)
        with self.assertRaises(Exception):
            pool.claim("g1", "old-terminal-7", 940)
        with self.assertRaises(Exception):
            pool.claim("g1", "radio-desk-3", 952)

    def test_warehouse_correction_voids_misrecorded_R(self):
        wh = Warehouse(self.world)
        wh.apply_srl_entries(self.world.srl_entries)
        chain = wh.chain["R5-12:44"]
        self.assertEqual(chain[0].op, "R")
        self.assertEqual(chain[0].reversed_by, 13)
        self.assertEqual(wh.valid_recorded_outbound("R5-12:44"), 0)
        self.assertTrue(any(e.op == "B" for e in wh.chain["R5-12:48"]))

    def test_node_storage_occupancy_and_release(self):
        storage = NodeStorage("truck-9", capacity_B=100, slots=1)
        receipt = storage.accept_segment("s1", route="r", kind="payload",
                                         ranges=[(0, 60)], at=1)
        self.assertEqual(receipt["occupied_bytes"], 60)
        with self.assertRaises(Exception):
            storage.accept_segment("s2", route="r", kind="payload",
                                   ranges=[(0, 50)], at=2)
        freed = storage.release("s1", acknowledged_by_receipt=True)
        self.assertEqual(freed, 60)
        self.assertEqual(storage.used_bytes, 0)

    def test_real_contact_capacity_margins(self):
        from relayops.domain import FleetPlanner
        planner = FleetPlanner(self.world)
        leg = RouteLeg("turn6", "truck-4", "turn-6", "truck-4", "tent-4",
                       (930, 951), 47, 1050,
                       [{"route": "field-edition", "bytes": 841,
                         "sig_bytes": 64, "store_bytes": 905}])
        ok, problems = leg.fits()
        self.assertTrue(ok, problems)
        self.assertEqual(leg.bundle_bytes(), 905)
        self.assertEqual(leg.transfer_budget_B(), 987)


class TestFullDrill(unittest.TestCase):
    def test_end_to_end_rehearsal_all_checks_pass(self):
        from relayops.drill import run_drill
        state_dir = Path(tempfile.mkdtemp(prefix="relayops-test-"))
        result = run_drill(repo_root=REPO_ROOT, fixtures_dir=FIXTURES,
                           state_dir=state_dir, echo=False)
        self.assertTrue(result.ok,
                         f"failed checks: "
                         f"{[c.name + ': ' + c.detail for c in result.checks if not c.ok]}")
        self.assertEqual(result.summary["failed"], 0)
        report = json.loads((state_dir / "drill-report.json").read_text(
            encoding="utf-8"))
        self.assertTrue(report["ok"])
        plan = json.loads((state_dir / "next-route-plan.json").read_text(
            encoding="utf-8"))
        remainders = {s["site"]: s["honorable_remainder"] for s in plan["shares"]}
        self.assertEqual(remainders,
                         {"tent-4": 5, "clinic": 3, "hill": 0, "ridge-2": 1})
        self.assertTrue(all(l["capacity_ok"] for l in plan["legs"]))
        for artifact in ("drill-report.md", "onboard-offline-receipt.json",
                         "clinic-followup.srl", "ridge-delivery.srl",
                         "trust-anchors.json", "terminal-facts.json",
                         "box-reconciliation.json", "business-ledger.json",
                         "tent4-receipt-before-change.json",
                         "tent4-receipt-after-change.json",
                         "tent4-receipt-before-change.sig",
                         "tent4-receipt-after-change.sig",
                         "ridge-pickup-register.json",
                         "new-route/hub-runtime.pub"):
            self.assertTrue((state_dir / artifact).exists(), artifact)
        # The generated ridge receipt must verify against its trust anchor.
        anchors = json.loads((state_dir / "trust-anchors.json").read_text(
            encoding="utf-8"))
        ridge_pub = bytes.fromhex(anchors["ridge-desk-r2"]["public_hex"])
        receipt = (state_dir / "new-route" / "ridge-counter-receipt.json").read_bytes()
        sig = (state_dir / "new-route" / "ridge-counter-receipt.sig").read_bytes()
        self.assertTrue(verify(ridge_pub, receipt, sig))
        # Both tent-4 batch-version receipts verify under the same desk key
        # but carry different epochs and digests.
        tent4_pub = bytes.fromhex(anchors["tent4-desk-vol2"]["public_hex"])
        before = (state_dir / "tent4-receipt-before-change.json").read_bytes()
        before_sig = (state_dir / "tent4-receipt-before-change.sig").read_bytes()
        after = (state_dir / "tent4-receipt-after-change.json").read_bytes()
        after_sig = (state_dir / "tent4-receipt-after-change.sig").read_bytes()
        self.assertTrue(verify(tent4_pub, before, before_sig))
        self.assertTrue(verify(tent4_pub, after, after_sig))
        self.assertNotEqual(json.loads(before)["receipt_id"],
                            json.loads(after)["receipt_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
