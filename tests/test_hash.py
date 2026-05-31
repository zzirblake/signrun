"""Streaming SHA256 + Merkle root utilities."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from signrun.hash import merkle_root, sha256_bytes, sha256_file

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_bytes_empty() -> None:
    assert sha256_bytes(b"") == EMPTY_SHA256


def test_sha256_bytes_known_vector() -> None:
    # "hello" -> 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
    assert sha256_bytes(b"hello") == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_sha256_file_small(tmp_path: Path) -> None:
    p = tmp_path / "small.txt"
    p.write_bytes(b"hello")
    assert sha256_file(p) == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_sha256_file_empty(tmp_path: Path) -> None:
    p = tmp_path / "empty.txt"
    p.write_bytes(b"")
    assert sha256_file(p) == EMPTY_SHA256


def test_sha256_file_large_chunks(tmp_path: Path) -> None:
    """File larger than the 1 MB chunk size; streaming must match in-memory."""
    p = tmp_path / "big.bin"
    # 3.5 MB of deterministic bytes; streaming must match in-memory.
    content = bytes(range(256)) * (3500 * 1024 // 256 + 1)
    content = content[: 3500 * 1024]
    p.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()
    assert sha256_file(p) == expected


def test_sha256_file_binary_with_nulls(tmp_path: Path) -> None:
    """Binary content with null bytes hashes correctly."""
    p = tmp_path / "binary.bin"
    content = b"\x00\x01\x02\x03\xff\xfe\xfd"
    p.write_bytes(content)
    expected = hashlib.sha256(content).hexdigest()
    assert sha256_file(p) == expected


def test_sha256_file_unicode_path(tmp_path: Path) -> None:
    """Files with non-ASCII path components hash correctly."""
    p = tmp_path / "データ.txt"
    p.write_bytes(b"unicode-path-content")
    expected = hashlib.sha256(b"unicode-path-content").hexdigest()
    assert sha256_file(p) == expected


def test_sha256_file_symlink_follows_target(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_bytes(b"linked-content")
    link = tmp_path / "link.txt"
    os.symlink(target, link)

    expected = hashlib.sha256(b"linked-content").hexdigest()
    assert sha256_file(link) == expected


def test_sha256_file_missing_raises_filenotfound(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        sha256_file(tmp_path / "does-not-exist.txt")


# ----- Merkle root -----


def test_merkle_root_empty() -> None:
    assert merkle_root([]) == EMPTY_SHA256


def test_merkle_root_single_item_is_deterministic() -> None:
    """Single-item input yields a stable root (leaf hash, no internal nodes).

    Computed as sha256(path.encode() + b":" + hash_bytes) -- no internal tree
    levels are needed for a single leaf.
    """
    items = [("a.txt", EMPTY_SHA256)]
    root_a = merkle_root(items)
    root_b = merkle_root(items)
    assert root_a == root_b
    expected_leaf_input = b"a.txt:" + bytes.fromhex(EMPTY_SHA256)
    expected_root = hashlib.sha256(expected_leaf_input).hexdigest()
    assert root_a == expected_root


def test_merkle_root_order_independence() -> None:
    """Inputs in any order produce the same root."""
    h1 = "a" * 64
    h2 = "b" * 64
    h3 = "c" * 64
    items_ascending = [("a.txt", h1), ("b.txt", h2), ("c.txt", h3)]
    items_descending = [("c.txt", h3), ("b.txt", h2), ("a.txt", h1)]
    items_shuffled = [("b.txt", h2), ("a.txt", h1), ("c.txt", h3)]
    assert merkle_root(items_ascending) == merkle_root(items_descending) == merkle_root(items_shuffled)


def test_merkle_root_different_paths_yield_different_roots() -> None:
    """Path is part of the leaf input; renaming a file changes the root."""
    h = "a" * 64
    root_a = merkle_root([("a.txt", h)])
    root_b = merkle_root([("b.txt", h)])
    assert root_a != root_b


def test_merkle_root_different_hashes_yield_different_roots() -> None:
    """Content change at any path changes the root."""
    root_a = merkle_root([("a.txt", "a" * 64)])
    root_b = merkle_root([("a.txt", "b" * 64)])
    assert root_a != root_b


def test_merkle_root_odd_count_duplicates_last_leaf() -> None:
    """Odd-count levels duplicate the last node (standard convention).

    Three items get padded to four via leaf duplication; verify the root
    matches the explicit manual construction.
    """
    items_3 = [("a.txt", "a" * 64), ("b.txt", "b" * 64), ("c.txt", "c" * 64)]
    a = hashlib.sha256(b"a.txt:" + bytes.fromhex("a" * 64)).digest()
    b = hashlib.sha256(b"b.txt:" + bytes.fromhex("b" * 64)).digest()
    c = hashlib.sha256(b"c.txt:" + bytes.fromhex("c" * 64)).digest()
    ab = hashlib.sha256(a + b).digest()
    cc = hashlib.sha256(c + c).digest()
    expected_root = hashlib.sha256(ab + cc).hexdigest()
    assert merkle_root(items_3) == expected_root


def test_merkle_root_rejects_invalid_hash() -> None:
    """Non-hex or wrong-length hash fields are rejected with ValueError."""
    with pytest.raises(ValueError):
        merkle_root([("a.txt", "not-a-hash")])
    with pytest.raises(ValueError):
        merkle_root([("a.txt", "ABCD" * 16)])  # uppercase rejected
    with pytest.raises(ValueError):
        merkle_root([("a.txt", "a" * 63)])  # short


def test_merkle_root_large_set_is_deterministic(tmp_path: Path) -> None:
    """Merkle root over a moderately large set is stable across runs."""
    items = [(f"path_{i:04d}.txt", hashlib.sha256(f"{i}".encode()).hexdigest()) for i in range(50)]
    root_1 = merkle_root(items)
    root_2 = merkle_root(items)
    assert root_1 == root_2
    # Shuffle and re-compute; root must match.
    items_shuffled = items[25:] + items[:25]
    assert merkle_root(items_shuffled) == root_1
