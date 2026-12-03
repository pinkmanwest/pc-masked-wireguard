import os
import time
import unittest

from transport import Frames, HEADER, MAX_PADDING


class TransportTests(unittest.TestCase):
    def setUp(self):
        key = os.urandom(32)
        self.client = Frames(key, server=False)
        self.server = Frames(key, server=True)
        self.packet = b"\x01\x00\x00\x00" + os.urandom(144)

    def test_round_trip_and_size(self):
        frame = self.client.seal(self.packet)
        overhead = 12 + HEADER.size + 16
        self.assertIn(len(frame), range(len(self.packet) + overhead, len(self.packet) + overhead + MAX_PADDING + 1))
        self.assertEqual(self.server.open(frame), self.packet)
        self.assertEqual(self.client.open(self.server.seal(self.packet)), self.packet)

    def test_tampering_wrong_direction_and_replay(self):
        frame = self.client.seal(self.packet)
        self.assertIsNone(self.server.open(frame[:-1] + bytes([frame[-1] ^ 1])))
        self.assertIsNone(self.client.open(frame))
        self.assertEqual(self.server.open(frame), self.packet)
        self.assertIsNone(self.server.open(frame))

    def test_reordered_frames(self):
        earlier = self.client.seal(self.packet)
        later = self.client.seal(self.packet)
        self.assertEqual(self.server.open(later), self.packet)
        self.assertEqual(self.server.open(earlier), self.packet)

    def test_old_authenticated_frame_is_ignored(self):
        nonce = os.urandom(12)
        stale = HEADER.pack(os.urandom(8), 1, int(time.time()) - 180, len(self.packet))
        frame = nonce + self.client.encoder.encrypt(nonce, stale + self.packet, None)
        self.assertIsNone(self.server.open(frame))


if __name__ == "__main__":
    unittest.main()
