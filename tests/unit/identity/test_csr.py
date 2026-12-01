"""Test the ANS-2 identity CSR builder."""

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from support.pki import AGENT_HOST, ANS_NAME, make_key

from a2a_trust.identity.csr import build_identity_csr
from a2a_trust.identity.names import ANSName


def test_csr_carries_the_ans2_names() -> None:
    """The CSR has one ANSName URI SAN, one host DNS SAN and CN equal to the host."""
    key = make_key(10)

    csr = build_identity_csr(key, ANSName.parse(ANS_NAME))

    sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sans.get_values_for_type(x509.UniformResourceIdentifier) == [ANS_NAME]
    assert sans.get_values_for_type(x509.DNSName) == [AGENT_HOST]
    assert len(list(sans)) == 2
    assert [a.value for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == [
        AGENT_HOST
    ]
    assert csr.is_signature_valid
    assert csr.public_key() == key.public_key()


def test_csr_is_deterministic() -> None:
    """The same key and name give the same CSR bytes."""
    name = ANSName.parse(ANS_NAME)

    assert build_identity_csr(make_key(10), name) == build_identity_csr(make_key(10), name)


def test_rejects_non_p256_key() -> None:
    """Only a P-256 identity key can make a CSR."""
    with pytest.raises(ValueError, match="P-256"):
        build_identity_csr(make_key(10, ec.SECP384R1()), ANSName.parse(ANS_NAME))
