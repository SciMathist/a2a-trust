"""Certificate fingerprints as ANS defines them: ``SHA256:<hex>`` over the full certificate DER."""

from __future__ import annotations

import hashlib
import hmac
import re

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

PREFIX = "SHA256:"
_HEX_RE = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)


class InvalidFingerprintError(ValueError):
    """Raised when a string is not a ``SHA256:<hex>`` fingerprint."""


class CertFingerprint:
    """SHA-256 of a certificate's DER bytes. Equality is constant-time."""

    __slots__ = ("_digest",)

    def __init__(self, digest: bytes) -> None:
        """Wrap a 32-byte SHA-256 digest.

        Raises:
            InvalidFingerprintError: If ``digest`` is not 32 bytes long.
        """
        if len(digest) != hashlib.sha256().digest_size:
            raise InvalidFingerprintError("digest must be 32 bytes")
        self._digest = bytes(digest)

    @classmethod
    def of(cls, certificate: x509.Certificate) -> CertFingerprint:
        """Compute the fingerprint of ``certificate``."""
        return cls(hashlib.sha256(certificate.public_bytes(Encoding.DER)).digest())

    @classmethod
    def parse(cls, text: str) -> CertFingerprint:
        """Parse ``SHA256:<hex>``; the hex digits may be in any letter case.

        Raises:
            InvalidFingerprintError: If ``text`` is not in that form.
        """
        hex_part = text.removeprefix(PREFIX)
        if hex_part == text or not _HEX_RE.fullmatch(hex_part):
            raise InvalidFingerprintError("not a SHA256:<hex> fingerprint")
        return cls(bytes.fromhex(hex_part))

    @property
    def digest(self) -> bytes:
        """Return the raw 32-byte digest."""
        return self._digest

    def __eq__(self, other: object) -> bool:
        """Compare digests in constant time."""
        if not isinstance(other, CertFingerprint):
            return NotImplemented
        return hmac.compare_digest(self._digest, other._digest)

    def __hash__(self) -> int:
        """Hash the digest, so fingerprints can be dictionary keys."""
        return hash(self._digest)

    def __str__(self) -> str:
        """Return ``SHA256:<lower-case hex>``."""
        return PREFIX + self._digest.hex()

    def __repr__(self) -> str:
        """Return a debug form that shows the fingerprint string."""
        return f"CertFingerprint({str(self)!r})"
