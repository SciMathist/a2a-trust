"""Verify a peer's ANS Identity Certificate chain against a trust store.

The ANS-2 rules checked here: a P-256 key, KU ``digitalSignature``, EKU
``clientAuth``, exactly one URI SAN that is an ANSName, exactly one DNS SAN
equal to its host, and an optional Common Name equal to that host. The
``cryptography`` client verifier then checks the chain and the validity window.

Every failure raises ``CertificateRejectedError`` with a fixed reason code. No
text from the peer's certificate goes into the error, so it is safe to log.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import TypeVar

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from .fingerprint import CertFingerprint
from .names import ANSName, InvalidANSNameError
from .trust_store import TrustStore

MAX_CHAIN_LENGTH = 4

_ExtensionT = TypeVar("_ExtensionT", bound=x509.ExtensionType)


class RejectReason(Enum):
    """Why an identity was rejected. The values are stable, loggable codes."""

    MALFORMED = "malformed"
    CHAIN_TOO_LONG = "chain_too_long"
    KEY_TYPE = "key_type"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    KEY_USAGE = "key_usage"
    EXTENDED_KEY_USAGE = "extended_key_usage"
    SUBJECT_ALT_NAME = "subject_alt_name"
    COMMON_NAME = "common_name"
    UNTRUSTED_CHAIN = "untrusted_chain"
    STATUS_UNAVAILABLE = "status_unavailable"
    STATUS_NOT_ACTIVE = "status_not_active"
    NOT_ATTESTED = "not_attested"


class CertificateRejectedError(Exception):
    """Raised when a peer identity fails verification."""

    def __init__(self, reason: RejectReason) -> None:
        """Store the reason; the message is the reason code only."""
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class VerifiedIdentity:
    """A peer identity whose certificate passed every check."""

    ans_name: ANSName
    certificate: x509.Certificate
    fingerprint: CertFingerprint
    public_key: ec.EllipticCurvePublicKey
    not_after: datetime


def load_pem_chain(pem: bytes) -> tuple[x509.Certificate, ...]:
    """Parse a PEM chain from a peer, leaf first.

    Raises:
        CertificateRejectedError: ``MALFORMED`` if the bytes hold no valid PEM certificate.
    """
    try:
        return tuple(x509.load_pem_x509_certificates(pem))
    except ValueError:
        raise CertificateRejectedError(RejectReason.MALFORMED) from None


def verify_identity_certificate(
    chain: Sequence[x509.Certificate], trust_store: TrustStore, now: datetime
) -> VerifiedIdentity:
    """Verify an identity certificate chain (leaf first) at time ``now``.

    Raises:
        ValueError: If ``now`` has no time zone.
        CertificateRejectedError: If any check fails.
    """
    if now.tzinfo is None:
        raise ValueError("now must be time-zone aware")
    if not chain:
        raise CertificateRejectedError(RejectReason.MALFORMED)
    if len(chain) > MAX_CHAIN_LENGTH:
        raise CertificateRejectedError(RejectReason.CHAIN_TOO_LONG)
    leaf = chain[0]
    public_key = _p256_public_key(leaf)
    _check_validity(leaf, now)
    _check_key_usage(leaf)
    _check_extended_key_usage(leaf)
    ans_name = _ans_name_from_sans(leaf)
    _check_common_name(leaf, ans_name.agent_host)
    _verify_chain(leaf, chain[1:], trust_store, now)
    return VerifiedIdentity(
        ans_name=ans_name,
        certificate=leaf,
        fingerprint=CertFingerprint.of(leaf),
        public_key=public_key,
        not_after=leaf.not_valid_after_utc,
    )


def _p256_public_key(cert: x509.Certificate) -> ec.EllipticCurvePublicKey:
    """Return the certificate's key if it is ECDSA P-256; reject it otherwise."""
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        raise CertificateRejectedError(RejectReason.KEY_TYPE) from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise CertificateRejectedError(RejectReason.KEY_TYPE)
    return key


def _check_validity(cert: x509.Certificate, now: datetime) -> None:
    """Reject a certificate outside its validity window at ``now``."""
    if now < cert.not_valid_before_utc:
        raise CertificateRejectedError(RejectReason.NOT_YET_VALID)
    if now > cert.not_valid_after_utc:
        raise CertificateRejectedError(RejectReason.EXPIRED)


def _check_key_usage(cert: x509.Certificate) -> None:
    """Require KU ``digitalSignature``."""
    if not _extension(cert, x509.KeyUsage, RejectReason.KEY_USAGE).digital_signature:
        raise CertificateRejectedError(RejectReason.KEY_USAGE)


def _check_extended_key_usage(cert: x509.Certificate) -> None:
    """Require EKU ``clientAuth``."""
    usages = _extension(cert, x509.ExtendedKeyUsage, RejectReason.EXTENDED_KEY_USAGE)
    if ExtendedKeyUsageOID.CLIENT_AUTH not in usages:
        raise CertificateRejectedError(RejectReason.EXTENDED_KEY_USAGE)


def _ans_name_from_sans(cert: x509.Certificate) -> ANSName:
    """Return the ANSName from a SAN of exactly one ANSName URI and one matching DNS name."""
    names = list(_extension(cert, x509.SubjectAlternativeName, RejectReason.SUBJECT_ALT_NAME))
    uris = [n.value for n in names if isinstance(n, x509.UniformResourceIdentifier)]
    hosts = [n.value for n in names if isinstance(n, x509.DNSName)]
    if len(names) != 2 or len(uris) != 1 or len(hosts) != 1:
        raise CertificateRejectedError(RejectReason.SUBJECT_ALT_NAME)
    try:
        ans_name = ANSName.parse(uris[0])
    except InvalidANSNameError:
        raise CertificateRejectedError(RejectReason.SUBJECT_ALT_NAME) from None
    if hosts[0].lower() != ans_name.agent_host:
        raise CertificateRejectedError(RejectReason.SUBJECT_ALT_NAME)
    return ans_name


def _check_common_name(cert: x509.Certificate, agent_host: str) -> None:
    """Allow no Common Name, or exactly one that equals ``agent_host``."""
    common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not common_names:
        return
    value = common_names[0].value
    if len(common_names) != 1 or not isinstance(value, str) or value.lower() != agent_host:
        raise CertificateRejectedError(RejectReason.COMMON_NAME)


def _verify_chain(
    leaf: x509.Certificate,
    intermediates: Sequence[x509.Certificate],
    trust_store: TrustStore,
    now: datetime,
) -> None:
    """Verify the chain to a trusted root with the ``cryptography`` client verifier."""
    verifier = (
        PolicyBuilder().store(Store(list(trust_store.roots))).time(now).build_client_verifier()
    )
    try:
        verifier.verify(leaf, list(intermediates))
    except (VerificationError, ValueError):
        raise CertificateRejectedError(RejectReason.UNTRUSTED_CHAIN) from None


def _extension(
    cert: x509.Certificate, extension_type: type[_ExtensionT], missing: RejectReason
) -> _ExtensionT:
    """Return the value of one extension, rejecting with ``missing`` when it is absent."""
    try:
        return cert.extensions.get_extension_for_class(extension_type).value
    except x509.ExtensionNotFound:
        raise CertificateRejectedError(missing) from None
    except ValueError:
        raise CertificateRejectedError(RejectReason.MALFORMED) from None
