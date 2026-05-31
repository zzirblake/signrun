"""Content-addressed hashing utilities for signrun.

Streaming SHA256 over file paths and bytes, plus a deterministic Merkle root
over a set of ``(path, hash)`` pairs for the ``working_dir.root_sha256`` field
of the in-toto Statement predicate.

The Merkle tree is a binary tree built bottom-up: leaves are
``sha256(path || b":" || hash_bytes)``; pairs are combined by
``sha256(left || right)``; an odd leaf at any level is paired with itself
(standard "duplicate the last leaf" convention). This is deterministic given
the same input set in any input order (the leaves are sorted by path before
the tree is built) and supports future Merkle-proof extensions in v0.2.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

_CHUNK_BYTES = 1 << 20  # 1 MB streaming chunks


def sha256_file(path: str | Path) -> str:
    """Return the lowercase hex SHA256 digest of a file, streaming 1 MB chunks.

    Symlinks are followed (the target's bytes are hashed). Raises ``OSError``
    on unreadable files (subclass behavior: ``FileNotFoundError``,
    ``PermissionError``). Empty files yield the canonical empty-SHA256 digest.
    """
    path = Path(path)
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA256 digest of an in-memory bytes object."""
    return hashlib.sha256(data).hexdigest()


def _hex_to_bytes(hex_digest: str) -> bytes:
    """Convert a lowercase-hex SHA256 digest to its 32-byte form.

    Raises ``ValueError`` if the input is not 64 lowercase hex chars.
    """
    if len(hex_digest) != 64 or not all(c in "0123456789abcdef" for c in hex_digest):
        raise ValueError(
            f"sha256 digest must be 64 lowercase hex chars, got {hex_digest!r}"
        )
    return bytes.fromhex(hex_digest)


def merkle_root(items: list[tuple[str, str]]) -> str:
    """Compute a deterministic binary-Merkle root over ``(path, hex_sha256)`` pairs.

    The input list is sorted by ``path`` before tree construction; the
    resulting root is therefore independent of caller order. Each leaf is
    ``sha256(path.encode("utf-8") + b":" + hash_bytes)``. Odd-count levels
    duplicate the last node (standard convention).

    Returns the lowercase hex digest of the root. Empty input yields the
    canonical empty-SHA256 digest.

    Raises ``ValueError`` if any item's hash field is not a 64-char lowercase
    hex string.
    """
    if not items:
        return hashlib.sha256(b"").hexdigest()

    # Sort by path for determinism.
    sorted_items = sorted(items, key=lambda pair: pair[0])

    # Leaf hashes.
    level: list[bytes] = []
    for path, hex_digest in sorted_items:
        hash_bytes = _hex_to_bytes(hex_digest)
        leaf_input = path.encode("utf-8") + b":" + hash_bytes
        level.append(hashlib.sha256(leaf_input).digest())

    # Build the tree bottom-up.
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])  # duplicate the last node
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            next_level.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        level = next_level

    return level[0].hex()
