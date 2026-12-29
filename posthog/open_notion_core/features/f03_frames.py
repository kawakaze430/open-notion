"""R07-F03 binary transport. The authenticated project always comes from the server."""

import json
import zlib
import struct
from enum import IntEnum
from typing import Any

from posthog.open_notion_core.features.f03_reconcile import _amount, _name

HEADER = struct.Struct("!4sBBHI")
FOOTER = struct.Struct("!I")
MAX_BYTES = 2 * 1024 * 1024


class BinaryFrameType(IntEnum):
    DELTA_PUSH = 1
    DELTA_ACK = 2
    SNAPSHOT_SYNC = 3
    RECONNECT_CATCHUP = 4
    HEARTBEAT = 5
    ERROR = 6


def _validate(body: dict[str, Any], tenant: str) -> None:
    if not isinstance(body, dict) or _name(body.get("tenant_id")) != tenant:
        raise ValueError("Invalid frame scope.")
    if set(body) != {"tenant_id", "session_id", "lamport_clock", "vector_clock", "payload"}:
        raise ValueError("Unknown frame fields.")
    _name(body.get("session_id"))
    _amount(body.get("lamport_clock"))
    vector = body.get("vector_clock")
    if not isinstance(body.get("payload"), dict) or not isinstance(vector, dict) or len(vector) > 4096:
        raise ValueError("Invalid frame fields.")
    for node, tick in vector.items():
        _name(node)
        _amount(tick)


def encode_binary_frame(kind: BinaryFrameType, body: dict[str, Any], *, tenant: str) -> bytes:
    _validate(body, tenant)
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("Frame exceeds size limit.")
    data = HEADER.pack(b"R07F", 1, int(kind), 0, len(raw)) + raw
    return data + FOOTER.pack(zlib.crc32(data))


def decode_binary_frame(data: bytes, *, tenant: str) -> tuple[BinaryFrameType, dict[str, Any]]:
    if len(data) < HEADER.size + FOOTER.size:
        raise ValueError("Truncated frame.")
    magic, version, kind, reserved, size = HEADER.unpack_from(data)
    if magic != b"R07F" or version != 1 or reserved or size > MAX_BYTES:
        raise ValueError("Invalid frame header.")
    if size != len(data) - HEADER.size - FOOTER.size:
        raise ValueError("Invalid frame header.")
    start = HEADER.size
    end = start + size
    if zlib.crc32(data[:end]) != FOOTER.unpack_from(data, end)[0]:
        raise ValueError("Invalid frame checksum.")
    body = json.loads(data[start:end])
    _validate(body, tenant)
    return BinaryFrameType(kind), body
