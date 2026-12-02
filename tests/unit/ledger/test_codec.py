"""Test canonical JSON and the envelope header encoding."""

import base64
import json

import pytest

from a2a_trust.ledger.codec import (
    MAX_HEADER_BYTES,
    MAX_SAFE_INT,
    CodecError,
    canonical,
    decode_header,
    encode_header,
)


def _b64(raw: bytes) -> str:
    """Return unpadded base64url of ``raw``."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_canonical_sorts_keys_and_drops_whitespace() -> None:
    """Keys are sorted and no whitespace is emitted."""
    assert canonical({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_canonical_keeps_unicode_values_as_utf8() -> None:
    """Non-ASCII string values are UTF-8, not escaped."""
    assert canonical({"k": "é"}) == '{"k":"é"}'.encode()


@pytest.mark.parametrize(
    "value",
    [
        {"f": 1.5},
        {"n": MAX_SAFE_INT + 1},
        {"é": 1},
        {"": 1},
        {1: 1},
        {"b": b"bytes"},
        {"t": (1, 2)},
    ],
)
def test_canonical_rejects_unsafe_values(value: object) -> None:
    """Floats, big integers, bad keys and non-JSON types are refused."""
    with pytest.raises(CodecError):
        canonical(value)


def test_header_round_trips() -> None:
    """Encoding then decoding gives back the same object."""
    value = {"seq": 3, "kind": "msg", "also": [[4, "ab"]], "conv": None}

    assert decode_header(encode_header(value)) == value


def test_header_has_no_padding() -> None:
    """The header uses unpadded base64url."""
    assert "=" not in encode_header({"a": 1})


def test_encode_refuses_oversized_header() -> None:
    """A record that would exceed the cap is refused at the sender."""
    with pytest.raises(CodecError, match="too large"):
        encode_header({"pad": "x" * MAX_HEADER_BYTES})


@pytest.mark.parametrize(
    "header",
    [
        "a" * (MAX_HEADER_BYTES + 1),
        "not base64!",
        "eyJ",
        _b64(b"[1,2]"),
        _b64(b'{"a":1.0}'),
        _b64(b'{"a":NaN}'),
        _b64(b'{"a":1,"a":2}'),
        _b64(b'{"b":1,"a":2}'),
        _b64(b'{"a": 1}'),
        _b64(b'{"a":"\\u00e9"}'),
        _b64(b"\xff\xfe"),
        _b64(json.dumps({"n": MAX_SAFE_INT + 1}).encode()),
    ],
)
def test_decode_rejects_bad_headers(header: str) -> None:
    """Oversized, non-base64url, non-JSON, non-object and non-canonical headers fail."""
    with pytest.raises(CodecError):
        decode_header(header)
