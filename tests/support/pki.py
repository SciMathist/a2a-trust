"""Build a deterministic test PKI: fixed keys, a fixed clock and deterministic CA signatures."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
ANS_NAME = "ans://v1.0.0.invoice.agents.example"
AGENT_HOST = "invoice.agents.example"
_NOT_SET = object()


@dataclass(frozen=True)
class TestCA:
    """A test certificate authority: its key and its certificate."""

    __test__ = False

    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate


def make_key(secret: int, curve: ec.EllipticCurve | None = None) -> ec.EllipticCurvePrivateKey:
    """Derive a private key from a fixed scalar; P-256 unless ``curve`` is given."""
    return ec.derive_private_key(secret, curve or ec.SECP256R1())


def make_root(secret: int = 1, name: str = "A2A Trust Test Root") -> TestCA:
    """Create a self-signed root CA valid for one year around ``NOW``."""
    key = make_key(secret)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(secret)
        .not_valid_before(NOW - timedelta(days=180))
        .not_valid_after(NOW + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage(cert_sign=True), critical=True)
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )
    return TestCA(key, cert)


def make_intermediate(root: TestCA, secret: int = 2) -> TestCA:
    """Create an intermediate CA signed by ``root`` that may sign only leaf certificates."""
    key = make_key(secret)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Test Intermediate {secret}")])
    root_ski = root.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root.cert.subject)
        .public_key(key.public_key())
        .serial_number(secret)
        .not_valid_before(NOW - timedelta(days=90))
        .not_valid_after(NOW + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(cert_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(root_ski),
            critical=False,
        )
        .sign(root.key, hashes.SHA256(), ecdsa_deterministic=True)
    )
    return TestCA(key, cert)


def issue_identity(
    ca: TestCA,
    leaf_key: ec.EllipticCurvePrivateKey,
    *,
    uris: Sequence[str] = (ANS_NAME,),
    dns_names: Sequence[str] = (AGENT_HOST,),
    extra_names: Sequence[x509.GeneralName] = (),
    common_name: object = _NOT_SET,
    digital_signature: bool = True,
    ekus: Sequence[x509.ObjectIdentifier] | None = (ExtendedKeyUsageOID.CLIENT_AUTH,),
    not_before: datetime = NOW - timedelta(days=1),
    not_after: datetime = NOW + timedelta(days=30),
    serial: int = 1000,
) -> x509.Certificate:
    """Issue an ANS-2 style identity certificate; keyword arguments break one rule each.

    Args:
        ca: The issuing CA.
        leaf_key: The agent's identity key.
        uris: URI SANs. The default is the one ANSName.
        dns_names: DNS SANs. The default is the one agent host.
        extra_names: Further SAN entries of any type.
        common_name: Subject CN. The default is the agent host; ``None`` omits it.
        digital_signature: Whether KU ``digitalSignature`` is set.
        ekus: EKU purposes; ``None`` omits the extension.
        not_before: Start of the validity window.
        not_after: End of the validity window.
        serial: Certificate serial number.
    """
    cn = AGENT_HOST if common_name is _NOT_SET else common_name
    attributes = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "A2A Trust Test")]
    if cn is not None:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, str(cn)))
    names: list[x509.GeneralName] = [x509.UniformResourceIdentifier(u) for u in uris]
    names += [x509.DNSName(d) for d in dns_names]
    names += extra_names
    ca_ski = ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(attributes))
        .issuer_name(ca.cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(digital_signature=digital_signature), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False
        )
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    if ekus is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(ekus)), critical=False)
    return builder.sign(ca.key, hashes.SHA256(), ecdsa_deterministic=True)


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


def make_csr(
    key: ec.EllipticCurvePrivateKey,
    *,
    uris: Sequence[str] = (ANS_NAME,),
    dns_names: Sequence[str] = (AGENT_HOST,),
    common_name: str | None = AGENT_HOST,
) -> x509.CertificateSigningRequest:
    """Build an identity CSR; keyword arguments break one ANS-2 rule each."""
    attributes = (
        [] if common_name is None else [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attributes))
    names: list[x509.GeneralName] = [x509.UniformResourceIdentifier(u) for u in uris]
    names += [x509.DNSName(d) for d in dns_names]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(key, hashes.SHA256(), ecdsa_deterministic=True)
