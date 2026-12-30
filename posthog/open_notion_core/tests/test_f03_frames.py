from typing import Any

import unittest

from posthog.open_notion_core.features.f03_frames import BinaryFrameType, decode_binary_frame, encode_binary_frame


class TestBinaryFrames(unittest.TestCase):
    def test_binary_frame_codec_roundtrip_and_corruption_rejection(self) -> None:
        for index, kind in enumerate(BinaryFrameType, start=1):
            data: dict[str, Any] = {
                "tenant_id": "alpha",
                "session_id": f"session-{index}",
                "lamport_clock": index * 3,
                "vector_clock": {"node": index},
                "payload": {"kind": kind.name},
            }
            frame = encode_binary_frame(kind, data, tenant="alpha")
            self.assertEqual(decode_binary_frame(frame, tenant="alpha"), (kind, data))
            with self.assertRaises(ValueError):
                decode_binary_frame(frame, tenant="beta")
            for corrupt in (frame[:-1], frame[:2], frame + b"x", frame[:-1] + bytes([frame[-1] ^ 1])):
                with self.assertRaises(ValueError):
                    decode_binary_frame(corrupt, tenant="alpha")
