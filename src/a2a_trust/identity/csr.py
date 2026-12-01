"""Build the identity CSR an agent sends to the ANS RA at registration (ANS-2)."""

from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .names import ANSName


def build_identity_csr(
    key: ec.EllipticCurvePrivateKey, ans_name: ANSName
) -> x509.CertificateSigningRequest:
    """Build a CSR with the ANSName as the one URI SAN and its host as the one DNS SAN.

    The Common Name is set to the host, which ANS-2 allows. The CSR is signed
    deterministically, so the same key and name always give the same bytes.

    Raises:
        ValueError: If ``key`` is not on the P-256 curve.
    """
    if not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("identity key must be ECDSA P-256")
    sans = [x509.UniformResourceIdentifier(str(ans_name)), x509.DNSName(ans_name.agent_host)]
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ans_name.agent_host)]))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )
