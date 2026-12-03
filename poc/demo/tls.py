"""Create a dev TLS CA and a server certificate for ``localhost``, 127.0.0.1 and given names.

These certificates are for the PoC's HTTPS links only. They are separate from the
ANS identity certificates, which sign messages and cannot serve TLS.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mock_ans.files import write_new

VALIDITY = timedelta(days=30)


@dataclass(frozen=True)
class TlsFiles:
    """The dev CA certificate, and the server certificate and key it signed."""

    ca: Path
    cert: Path
    key: Path

    @classmethod
    def at(cls, folder: Path) -> TlsFiles:
        """Return the file names inside ``folder``."""
        return cls(folder / "ca.pem", folder / "cert.pem", folder / "key.pem")


def make_dev_tls(folder: Path, names: Sequence[str] = ("localhost", "127.0.0.1")) -> TlsFiles:
    """Write a new dev CA and a server certificate for ``names`` into ``folder``.

    Each name is a host name or an IP address; the certificate is valid for all of them.

    Raises:
        FileExistsError: If the files already exist.
    """
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a2a-trust PoC dev TLS CA")])
    ca = (
        _base(ca_name, ca_name, ca_key.public_key(), now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    alt_names = [_alt_name(name) for name in dict.fromkeys(names)]
    server = (
        _base(server_name, ca_name, server_key.public_key(), now)
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    folder.mkdir(parents=True, exist_ok=True)
    files = TlsFiles.at(folder)
    write_new(files.ca, ca.public_bytes(Encoding.PEM), mode=0o644)
    write_new(files.cert, server.public_bytes(Encoding.PEM), mode=0o644)
    key_pem = server_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    write_new(files.key, key_pem, mode=0o600)
    return files


def _alt_name(name: str) -> x509.GeneralName:
    """Return ``name`` as an IP address or a DNS name entry."""
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def _base(
    subject: x509.Name, issuer: x509.Name, key: ec.EllipticCurvePublicKey, now: datetime
) -> x509.CertificateBuilder:
    """Start a certificate valid from one hour ago for ``VALIDITY``."""
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + VALIDITY)
    )
