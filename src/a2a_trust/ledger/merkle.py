"""Merkle roots and inclusion proofs over the entry hashes of one block.

A leaf is hashed with a ``0x00`` prefix and an inner node with a ``0x01`` prefix,
so a leaf can never be mistaken for a node. An odd node moves up a level
unchanged. A proof lists the sibling hashes from a leaf up to the root.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from enum import Enum

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class Side(Enum):
    """Which side of the running hash a sibling sits on."""

    LEFT = "L"
    RIGHT = "R"


@dataclass(frozen=True)
class ProofStep:
    """One sibling on the path from a leaf to the root."""

    side: Side
    sibling: bytes


def leaf_hash(data: bytes) -> bytes:
    """Hash a leaf with the leaf prefix."""
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Hash an inner node with the node prefix."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Return the root over ``leaves``.

    Raises:
        ValueError: If ``leaves`` is empty; a block holds at least one entry.
    """
    if not leaves:
        raise ValueError("a block needs at least one entry")
    level = [leaf_hash(leaf) for leaf in leaves]
    while len(level) > 1:
        level = _next_level(level)
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> tuple[ProofStep, ...]:
    """Return the proof that ``leaves[index]`` is under the root.

    Raises:
        IndexError: If ``index`` is outside ``leaves``.
    """
    if not 0 <= index < len(leaves):
        raise IndexError(index)
    level = [leaf_hash(leaf) for leaf in leaves]
    steps: list[ProofStep] = []
    while len(level) > 1:
        sibling = index ^ 1
        if sibling < len(level):
            side = Side.LEFT if sibling < index else Side.RIGHT
            steps.append(ProofStep(side, level[sibling]))
        level = _next_level(level)
        index //= 2
    return tuple(steps)


def verify_proof(leaf: bytes, proof: tuple[ProofStep, ...], root: bytes) -> bool:
    """Return whether ``proof`` leads from ``leaf`` to ``root``; compare in constant time."""
    running = leaf_hash(leaf)
    for step in proof:
        if step.side is Side.LEFT:
            running = node_hash(step.sibling, running)
        else:
            running = node_hash(running, step.sibling)
    return hmac.compare_digest(running, root)


def _next_level(level: list[bytes]) -> list[bytes]:
    """Pair up one level; an odd last node moves up unchanged."""
    out = []
    for i in range(0, len(level), 2):
        if i + 1 < len(level):
            out.append(node_hash(level[i], level[i + 1]))
        else:
            out.append(level[i])
    return out
