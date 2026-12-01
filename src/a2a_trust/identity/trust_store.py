"""The set of root certificates an agent trusts to issue identity certificates."""

from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509


@dataclass(frozen=True)
class TrustStore:
    """Trusted root CA certificates, loaded from local configuration."""

    roots: tuple[x509.Certificate, ...]

    def __post_init__(self) -> None:
        """Reject an empty store, which would trust nothing and hide a config error.

        Raises:
            ValueError: If ``roots`` is empty.
        """
        if not self.roots:
            raise ValueError("trust store needs at least one root certificate")

    @classmethod
    def from_pem(cls, pem: bytes) -> TrustStore:
        """Load every certificate in a PEM bundle as a trusted root.

        Raises:
            ValueError: If the bundle holds no valid PEM certificate.
        """
        return cls(tuple(x509.load_pem_x509_certificates(pem)))
