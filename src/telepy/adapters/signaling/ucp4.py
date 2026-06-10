"""ucp4 wire codec - HTTP-over-MQTT framing as pure zlib + JSON.

Role in the architecture: a leaf helper for the MQTT signaling adapter
(`mqtt.py`). It encodes/decodes the ucp4 byte stream that tunnels an HTTP
request/response over the AWS IoT MQTT transport, with no I/O of its own so it
stays dependency-free and unit-testable.

Wire format - a ucp4 payload is one or more length-prefixed frames:

    [b0][b1][b2][00][uint32 length, big-endian] + zlib(JSON)

The three leading type bytes distinguish frame kinds. A tunneled-HTTP message is
two frames: the request/response envelope (``01 01 01``) followed by the JSON
body (``02 03 01``). Verified against captured reference traffic; see
recon/fixtures/.
"""

from __future__ import annotations

import json
import zlib
from dataclasses import dataclass

HEADER_LEN = 8


@dataclass
class Frame:
    """A single parsed ucp4 frame: the three type bytes, the declared payload
    length, and the still-compressed body (``raw``)."""

    b0: int
    b1: int
    b2: int
    length: int
    raw: bytes


def iter_frames(payload: bytes):
    """Yield each :class:`Frame` in ``payload``, stopping on a truncated frame.

    Args:
        payload: Concatenated ucp4 frames as received off the wire.

    Yields:
        One :class:`Frame` per header found; ``raw`` is the compressed body.
    """
    i, n = 0, len(payload)
    while i + HEADER_LEN <= n:
        b0, b1, b2, _ = payload[i : i + 4]
        length = int.from_bytes(payload[i + 4 : i + 8], "big")
        start = i + HEADER_LEN
        chunk = payload[start : start + length]
        yield Frame(b0, b1, b2, length, chunk)
        if len(chunk) < length:
            return
        i = start + length


def _inflate(chunk: bytes) -> bytes:
    """Inflate a frame body, tolerating both zlib-wrapped and raw-DEFLATE streams."""
    try:
        return zlib.decompress(chunk)
    except zlib.error:
        return zlib.decompress(chunk, -zlib.MAX_WBITS)


def _frame(body: bytes, b0: int, b1: int, b2: int) -> bytes:
    """Build one ucp4 frame: type bytes + big-endian length + zlib(body)."""
    comp = zlib.compress(body)
    return bytes([b0, b1, b2, 0]) + len(comp).to_bytes(4, "big") + comp


def _dumps(obj: dict) -> bytes:
    """Serialize ``obj`` to compact (separator-free) JSON bytes."""
    return json.dumps(obj, separators=(",", ":")).encode()


def encode_http_request(method: str, path: str, body: dict, req_id: str) -> bytes:
    """Encode a tunneled HTTP request as a two-frame ucp4 payload.

    Args:
        method: HTTP method (e.g. ``"POST"``).
        path: Request path on the target console's API.
        body: JSON-serializable request body.
        req_id: Correlation id echoed by the response and used in MQTT topics.

    Returns:
        The envelope frame (``01 01 01``) followed by the body frame (``02 03 01``).
    """
    envelope = {
        "method": method,
        "path": path,
        "id": req_id,
        "type": "httpRequest",
        "headers": {"content-type": "application/json"},
    }
    return _frame(_dumps(envelope), 1, 1, 1) + _frame(_dumps(body), 2, 3, 1)


def decode_http_response(payload: bytes) -> tuple[dict, dict]:
    """Decode a tunneled HTTP response into ``(envelope, body)``.

    Args:
        payload: Concatenated response frames as received off the wire.

    Returns:
        A tuple of the decoded envelope dict (status, headers) and the body
        dict; either is ``{}`` if its frame is absent or empty.
    """
    parts = [_inflate(fr.raw) for fr in iter_frames(payload)]
    env = json.loads(parts[0]) if parts else {}
    body = json.loads(parts[1]) if len(parts) > 1 and parts[1].strip() else {}
    return env, body


def decode_all(payload: bytes) -> list:
    """Decode every frame's JSON (diagnostics / fixtures)."""
    out = []
    for fr in iter_frames(payload):
        raw = _inflate(fr.raw)
        try:
            out.append(json.loads(raw))
        except json.JSONDecodeError:
            out.append(raw)
    return out
