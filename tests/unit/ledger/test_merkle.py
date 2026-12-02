"""Test Merkle roots and proofs."""

import hashlib

import pytest

from a2a_trust.ledger.merkle import (
    ProofStep,
    Side,
    leaf_hash,
    merkle_proof,
    merkle_root,
    node_hash,
    verify_proof,
)


def _leaves(count: int) -> list[bytes]:
    """Return ``count`` distinct 32-byte leaves."""
    return [hashlib.sha256(bytes([i])).digest() for i in range(count)]


def test_single_leaf_root_is_its_leaf_hash() -> None:
    """One leaf: the root is the prefixed leaf hash."""
    leaves = _leaves(1)

    assert merkle_root(leaves) == leaf_hash(leaves[0])


def test_three_leaves_promote_the_odd_node() -> None:
    """Three leaves: the third leaf hash moves up unchanged."""
    a, b, c = (leaf_hash(x) for x in _leaves(3))

    assert merkle_root(_leaves(3)) == node_hash(node_hash(a, b), c)


def test_leaf_and_node_prefixes_differ() -> None:
    """A leaf hash never equals a node hash over the same bytes (second-preimage guard)."""
    x, y = _leaves(2)

    assert leaf_hash(x + y) != node_hash(x, y)
    assert leaf_hash(b"") == hashlib.sha256(b"\x00").digest()


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17])
def test_every_proof_verifies(count: int) -> None:
    """Each leaf's proof leads to the root, for odd and even sizes."""
    leaves = _leaves(count)
    root = merkle_root(leaves)

    for index, leaf in enumerate(leaves):
        assert verify_proof(leaf, merkle_proof(leaves, index), root)


def test_proof_fails_for_another_leaf_or_root() -> None:
    """A proof does not verify a different leaf or a different root."""
    leaves = _leaves(5)
    proof = merkle_proof(leaves, 2)

    assert not verify_proof(leaves[3], proof, merkle_root(leaves))
    assert not verify_proof(leaves[2], proof, merkle_root(_leaves(6)))


def test_tampered_proof_step_fails() -> None:
    """Changing one sibling breaks the proof."""
    leaves = _leaves(4)
    proof = list(merkle_proof(leaves, 1))
    proof[0] = ProofStep(proof[0].side, b"\x00" * 32)

    assert not verify_proof(leaves[1], tuple(proof), merkle_root(leaves))


def test_proof_sides() -> None:
    """In a pair, leaf 0's sibling is on the right and leaf 1's on the left."""
    leaves = _leaves(2)

    assert merkle_proof(leaves, 0)[0].side is Side.RIGHT
    assert merkle_proof(leaves, 1)[0].side is Side.LEFT


def test_empty_and_out_of_range_are_errors() -> None:
    """An empty block has no root; a proof index must be inside the leaves."""
    with pytest.raises(ValueError):
        merkle_root([])
    with pytest.raises(IndexError):
        merkle_proof(_leaves(2), 2)
