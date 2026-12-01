"""Mock ANS private CA: a P-256 root that issues ANS-2 Identity Certificates from CSRs.

Dev-only. The root key is stored unencrypted under ``.pki/``, which git ignores.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from a2a_trust.identity.names import ANSName

ROOT_NAME = "A2A Trust Mock ANS Root"
ROOT_LIFETIME = timedelta(days=3650)
IDENTITY_VALIDITY = timedelta(days=30)
KEY_FILE = "root-key.pem"
CERT_FILE = "root-cert.pem"

Clock = Callable[[], datetime]
SerialSource = Callable[[], int]


class CsrRejectReason(Enum):
    """Why the CA refused a CSR. The values are stable error codes."""

    BAD_SIGNATURE = "BAD_CSR_SIGNATURE"
    KEY_TYPE = "UNSUPPORTED_KEY_TYPE"
    SUBJECT_ALT_NAME = "INVALID_SUBJECT_ALT_NAME"
    COMMON_NAME = "INVALID_COMMON_NAME"


class CsrRejectedError(ValueError):
    """Raised when an identity CSR breaks an ANS-2 rule."""

    def __init__(self, reason: CsrRejectReason) -> None:
        """Store the reason; the message is the reason code only."""
        super().__init__(reason.value)
        self.reason = reason


class MockCA:
    """Issue Identity Certificates signed by a self-signed P-256 root."""

    def __init__(
        self,
        key: ec.EllipticCurvePrivateKey,
        root_cert: x509.Certificate,
        clock: Clock,
        serial_source: SerialSource,
        validity: timedelta = IDENTITY_VALIDITY,
    ) -> None:
        """Wrap an existing root key and certificate.

        Args:
            key: The root private key.
            root_cert: The self-signed root certificate for ``key``.
            clock: Returns the current time, time-zone aware.
            serial_source: Returns a new positive serial number per call.
            validity: How long each issued certificate is valid.
        """
        self._key = key
        self._root = root_cert
        self._clock = clock
        self._serial_source = serial_source
        self._validity = validity

    @classmethod
    def create(
        cls,
        key: ec.EllipticCurvePrivateKey,
        clock: Clock,
        serial_source: SerialSource,
        validity: timedelta = IDENTITY_VALIDITY,
    ) -> MockCA:
        """Create a CA with a new self-signed root for ``key``, valid from now for ten years."""
        now = clock()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ROOT_NAME)])
        root = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(serial_source())
            .not_valid_before(now)
            .not_valid_after(now + ROOT_LIFETIME)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_key_usage(cert_sign=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
        )
        return cls(key, root, clock, serial_source, validity)

    @classmethod
    def load(
        cls,
        directory: Path,
        clock: Clock,
        serial_source: SerialSource,
        validity: timedelta = IDENTITY_VALIDITY,
    ) -> MockCA:
        """Load the root key and certificate that ``save`` wrote to ``directory``.

        Raises:
            ValueError: If the files are missing, malformed, or the key is not P-256.
        """
        key = load_pem_private_key((directory / KEY_FILE).read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError("mock CA root key must be ECDSA P-256")
        root = x509.load_pem_x509_certificate((directory / CERT_FILE).read_bytes())
        return cls(key, root, clock, serial_source, validity)

    def save(self, directory: Path) -> None:
        """Write the root key (mode 0600) and certificate; never overwrite existing files.

        Raises:
            FileExistsError: If either file already exists.
        """
        directory.mkdir(parents=True, exist_ok=True)
        key_pem = self._key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        _write_new(directory / KEY_FILE, key_pem, mode=0o600)
        _write_new(directory / CERT_FILE, self._root.public_bytes(Encoding.PEM), mode=0o644)

    @property
    def root_certificate(self) -> x509.Certificate:
        """Return the self-signed root certificate."""
        return self._root

    def issue_identity(
        self, csr: x509.CertificateSigningRequest, ans_name: ANSName
    ) -> x509.Certificate:
        """Issue an Identity Certificate for ``ans_name`` from ``csr``.

        The CA checks the CSR against ANS-2 and then sets every extension itself.
        It copies nothing else from the CSR.

        Raises:
            CsrRejectedError: If the CSR breaks an ANS-2 rule.
        """
        public_key = check_identity_csr(csr, ans_name)
        now = self._clock()
        not_after = min(now + self._validity, self._root.not_valid_after_utc)
        host = ans_name.agent_host
        sans = [x509.UniformResourceIdentifier(str(ans_name)), x509.DNSName(host)]
        root_ski = self._root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(self._root.subject)
            .public_key(public_key)
            .serial_number(self._serial_source())
            .not_valid_before(now)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(digital_signature=True), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(root_ski), False
            )
            .sign(self._key, hashes.SHA256(), ecdsa_deterministic=True)
        )


def check_identity_csr(
    csr: x509.CertificateSigningRequest, ans_name: ANSName
) -> ec.EllipticCurvePublicKey:
    """Check a CSR against the ANS-2 rules for ``ans_name``; return its P-256 public key.

    Raises:
        CsrRejectedError: If the CSR breaks a rule.
    """
    if not csr.is_signature_valid:
        raise CsrRejectedError(CsrRejectReason.BAD_SIGNATURE)
    key = csr.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise CsrRejectedError(CsrRejectReason.KEY_TYPE)
    try:
        names = list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except (x509.ExtensionNotFound, ValueError):
        raise CsrRejectedError(CsrRejectReason.SUBJECT_ALT_NAME) from None
    expected = {x509.UniformResourceIdentifier(str(ans_name)), x509.DNSName(ans_name.agent_host)}
    if len(names) != 2 or set(names) != expected:
        raise CsrRejectedError(CsrRejectReason.SUBJECT_ALT_NAME)
    common_names = [a.value for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if common_names not in ([], [ans_name.agent_host]):
        raise CsrRejectedError(CsrRejectReason.COMMON_NAME)
    return key


def _key_usage(*, digital_signature: bool = False, cert_sign: bool = False) -> x509.KeyUsage:
    """Build a KeyUsage with only the given bits set."""
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=cert_sign,
        crl_sign=cert_sign,
        encipher_only=False,
        decipher_only=False,
    )


def _write_new(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` with ``data``; fail if it exists."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
