"""6 Merkle tree and proofs.

A leaf is hashed with a 0x00 prefix and an inner node with a 0x01 prefix, so
a leaf can never be mistaken for a node. An odd node moves up a level
unchanged. A proof is the list of sibling hashes from a leaf to the root.
"""

from __future__ import annotations

import hashlib
from typing import Literal

Side = Literal["L", "R"]
Proof = list[tuple[Side, str]]


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _next_level(level: list[bytes]) -> list[bytes]:
    out = []
    for i in range(0, len(level), 2):
        if i + 1 < len(level):
            out.append(node_hash(level[i], level[i + 1]))
        else:
            out.append(level[i])  # odd node moves up unchanged
    return out


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("a block needs at least one entry")
    level = [leaf_hash(x) for x in leaves]
    while len(level) > 1:
        level = _next_level(level)
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> Proof:
    if not 0 <= index < len(leaves):
        raise IndexError(index)
    level = [leaf_hash(x) for x in leaves]
    proof: Proof = []
    while len(level) > 1:
        sibling = index ^ 1
        if sibling < len(level):
            side: Side = "L" if sibling < index else "R"
            proof.append((side, level[sibling].hex()))
        level = _next_level(level)
        index //= 2
    return proof


def verify_proof(leaf: bytes, proof: Proof, root: bytes) -> bool:
    h = leaf_hash(leaf)
    for side, sibling_hex in proof:
        sibling = bytes.fromhex(sibling_hex)
        h = node_hash(sibling, h) if side == "L" else node_hash(h, sibling)
    return h == root
