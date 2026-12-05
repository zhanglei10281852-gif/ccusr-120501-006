import json
from pathlib import Path
import struct
import unittest
import zlib


FIXTURES = Path(__file__).resolve().parents[1] / 'fixtures'


class Records(unittest.TestCase):
    def test_binary_frame_integrity_and_identity(self):
        raw = (FIXTURES / 'frames.bin').read_bytes()
        packets = set()
        repeated = False
        while raw:
            magic, node, boot, seq, part, count, length = struct.unpack_from('<HHHHBBH', raw)
            self.assertEqual(magic, 0x5945)
            self.assertLess(part, count)
            end = 12 + length
            self.assertEqual(zlib.crc32(raw[:end]), struct.unpack_from('<I', raw, end)[0])
            frame = (node, boot, seq, part)
            repeated |= frame in packets
            packets.add(frame)
            raw = raw[end + 4:]
        self.assertEqual({frame[0] for frame in packets}, {24, 43, 84})
        self.assertTrue(repeated)

    def test_distinguishes_material_names_from_compatible_batch(self):
        materials = json.loads((FIXTURES / 'material.json').read_text(encoding='utf-8'))
        field = json.loads((FIXTURES / 'field.json').read_text(encoding='utf-8'))
        lighting = [item for item in materials['catalog'] if item['name']=='应急照明']
        self.assertEqual(len({item['supply'] for item in lighting}),2)
        self.assertTrue(set(item['crate'] for item in field['physical']) <= set(item['id'] for item in materials['crate']))
