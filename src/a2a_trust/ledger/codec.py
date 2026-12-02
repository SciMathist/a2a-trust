"""Canonical JSON and the ``A2A-Trust-Envelope`` header encoding.

Every hashed or signed record is canonical JSON: sorted ASCII keys, no
whitespace, integers only. With ASCII keys and no floats this matches RFC 8785
(JCS). The header carries base64url (no padding) of those bytes. Decoding
accepts only the canonical form, so one record has exactly one byte string and
one hash.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

HEADER_NAME = "A2A-Trust-Envelope"
MAX_HEADER_BYTES = 8 * 1024
MAX_SAFE_INT = 2**53 - 1

_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)
_KEY_RE = re.compile(r"[A-Za-z0-9_]+", re.ASCII)


class CodecError(ValueError):
    """Raised when a value cannot be encoded or a header cannot be decoded."""


def canonical(value: Any) -> bytes:
    """Return the canonical JSON bytes of ``value``.

    Raises:
        CodecError: If ``value`` holds a float, a non-ASCII or empty key, an integer
            outside the JSON-safe range, or a type JSON cannot hold.
    """
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def encode_header(value: dict[str, Any]) -> str:
    """Encode a record for the envelope header.

    Raises:
        CodecError: If the value is not canonical-JSON safe or the header would
            exceed ``MAX_HEADER_BYTES``.
    """
    text = base64.urlsafe_b64encode(canonical(value)).decode("ascii").rstrip("=")
    if len(text) > MAX_HEADER_BYTES:
        raise CodecError("envelope header too large")
    return text


def decode_header(text: str) -> dict[str, Any]:
    """Decode an untrusted header into a JSON object in canonical form.

    Raises:
        CodecError: If the header is too large, not base64url, not JSON, not an
            object, or not in canonical form.
    """
    if len(text) > MAX_HEADER_BYTES or not _BASE64URL_RE.fullmatch(text):
        raise CodecError("bad envelope header")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        value = json.loads(
            raw.decode("utf-8"),
            parse_float=_no_float,
            parse_constant=_no_float,
            object_pairs_hook=_unique_keys,
        )
    except (binascii.Error, UnicodeDecodeError, ValueError):
        raise CodecError("bad envelope header") from None
    if not isinstance(value, dict) or canonical(value) != raw:
        raise CodecError("envelope header is not canonical")
    return value


def _check(value: Any) -> None:
    """Raise ``CodecError`` unless ``value`` is canonical-JSON safe, recursively."""
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if not -MAX_SAFE_INT <= value <= MAX_SAFE_INT:
            raise CodecError("integer out of range")
        return
    if isinstance(value, list):
        for item in value:
            _check(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
                raise CodecError("keys must be non-empty ASCII names")
            _check(item)
        return
    raise CodecError(f"cannot encode {type(value).__name__}")


def _no_float(text: str) -> None:
    """Reject floats, NaN and infinities while parsing."""
    raise CodecError("floats are not allowed")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object, rejecting duplicate keys."""
    out: dict[str, Any] = {}
    for key, item in pairs:
        if key in out:
            raise CodecError("duplicate key")
        out[key] = item
    return out
