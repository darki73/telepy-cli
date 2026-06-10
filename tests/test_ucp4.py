"""Tests for the ucp4 wire codec (HTTP-over-MQTT zlib+JSON framing)."""

import json
import zlib

from telepy.adapters.signaling import ucp4


def _build_frame_raw(raw_body, b0, b1, b2):
    comp = zlib.compress(raw_body)
    return bytes([b0, b1, b2, 0]) + len(comp).to_bytes(4, "big") + comp


def _build_frame(obj, b0, b1, b2):
    """Build one ucp4 frame the way the codec expects, for response fixtures."""
    body = json.dumps(obj, separators=(",", ":")).encode()
    return _build_frame_raw(body, b0, b1, b2)


def test_encode_http_request_two_frames_with_type_bytes():
    payload = ucp4.encode_http_request("POST", "/api/thing", {"k": "v"}, "req-1")
    frames = list(ucp4.iter_frames(payload))
    assert len(frames) == 2
    assert (frames[0].b0, frames[0].b1, frames[0].b2) == (1, 1, 1)
    assert (frames[1].b0, frames[1].b1, frames[1].b2) == (2, 3, 1)


def test_encode_http_request_envelope_roundtrip():
    payload = ucp4.encode_http_request("PUT", "/x/y", {"a": 1, "b": [2, 3]}, "abc")
    decoded = ucp4.decode_all(payload)
    envelope, body = decoded[0], decoded[1]
    assert envelope["method"] == "PUT"
    assert envelope["path"] == "/x/y"
    assert envelope["id"] == "abc"
    assert envelope["type"] == "httpRequest"
    assert envelope["headers"] == {"content-type": "application/json"}
    assert body == {"a": 1, "b": [2, 3]}


def test_frame_length_header_matches_compressed_body():
    payload = ucp4.encode_http_request("GET", "/p", {}, "id0")
    for fr in ucp4.iter_frames(payload):
        # The declared length equals the actual compressed chunk length and the
        # chunk inflates to valid JSON.
        assert fr.length == len(fr.raw)
        json.loads(zlib.decompress(fr.raw))


def test_decode_http_response_returns_envelope_and_body():
    env_frame = _build_frame({"statusCode": 200, "type": "httpResponse", "headers": {}}, 1, 1, 1)
    body_frame = _build_frame({"ok": True, "data": [1, 2, 3]}, 2, 3, 1)
    envelope, body = ucp4.decode_http_response(env_frame + body_frame)
    assert envelope["statusCode"] == 200
    assert envelope["type"] == "httpResponse"
    assert body == {"ok": True, "data": [1, 2, 3]}


def test_decode_http_response_missing_body_frame_yields_empty_dict():
    env_frame = _build_frame({"statusCode": 404}, 1, 1, 1)
    envelope, body = ucp4.decode_http_response(env_frame)
    assert envelope["statusCode"] == 404
    assert body == {}


def test_decode_http_response_empty_payload():
    envelope, body = ucp4.decode_http_response(b"")
    assert envelope == {}
    assert body == {}


def test_decode_http_response_blank_body_frame_yields_empty_dict():
    env_frame = _build_frame({"statusCode": 204}, 1, 1, 1)
    # A body frame whose decompressed content is only whitespace.
    blank = _build_frame_raw(b"   ", 2, 3, 1)
    envelope, body = ucp4.decode_http_response(env_frame + blank)
    assert envelope["statusCode"] == 204
    assert body == {}


def test_inflate_tolerates_raw_deflate_stream():
    co = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = co.compress(b'{"x":1}') + co.flush()
    assert ucp4._inflate(raw) == b'{"x":1}'


def test_iter_frames_stops_on_truncated_frame():
    good = _build_frame({"statusCode": 200}, 1, 1, 1)
    body = _build_frame({"big": "payload"}, 2, 3, 1)
    # Drop the last few bytes of the second frame's body: header declares more
    # than is present, so iteration yields the truncated frame then stops.
    truncated = good + body[:-4]
    frames = list(ucp4.iter_frames(truncated))
    assert len(frames) == 2
    last = frames[-1]
    assert len(last.raw) < last.length


def test_iter_frames_ignores_dangling_partial_header():
    good = _build_frame({"statusCode": 200}, 1, 1, 1)
    # Fewer than HEADER_LEN trailing bytes are not a frame at all.
    frames = list(ucp4.iter_frames(good + b"\x01\x02"))
    assert len(frames) == 1


def test_decode_all_returns_raw_on_non_json_body():
    co = zlib.compressobj()
    raw = co.compress(b"not-json-at-all") + co.flush()
    frame = bytes([2, 3, 1, 0]) + len(raw).to_bytes(4, "big") + raw
    out = ucp4.decode_all(frame)
    assert out == [b"not-json-at-all"]


def test_header_len_constant():
    assert ucp4.HEADER_LEN == 8
