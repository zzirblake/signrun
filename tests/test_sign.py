"""Ed25519 key management, signing, fingerprint comparison."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from signrun.exceptions import KeyloadError, MissingKey
from signrun.sign import (
    FINGERPRINT_RE,
    compare_fingerprints,
    compute_fingerprint,
    generate_keypair,
    load_private_key,
    load_public_key,
    parse_fingerprint,
    public_key_from_base64_raw,
    public_key_from_raw_bytes,
    public_key_to_base64_raw,
    public_key_to_raw_bytes,
    public_key_to_spki_der,
    save_keypair,
    sign_bytes,
    verify_signature,
)

# ----- Keypair generation and persistence -----


def test_generate_keypair_returns_ed25519_pair() -> None:
    priv, pub = generate_keypair()
    # Round-trip a sign/verify confirms the pair is functional.
    signature = sign_bytes(priv, b"test-data")
    assert verify_signature(pub, signature, b"test-data") is True


def test_save_and_load_keypair_roundtrip(tmp_path: Path) -> None:
    priv, pub = generate_keypair()
    priv_path = tmp_path / "keys" / "default.ed25519"
    pub_path = tmp_path / "keys" / "default.ed25519.pub"

    save_keypair(priv, pub, priv_path, pub_path)

    # Files exist with correct permissions (mode 0600 for private, 0644 for public).
    assert priv_path.exists()
    assert pub_path.exists()
    priv_mode = stat.S_IMODE(os.stat(priv_path).st_mode)
    pub_mode = stat.S_IMODE(os.stat(pub_path).st_mode)
    assert priv_mode == 0o600, f"Private key mode is {oct(priv_mode)}, expected 0o600"
    assert pub_mode == 0o644, f"Public key mode is {oct(pub_mode)}, expected 0o644"

    # Round-trip: load, sign, verify against newly-loaded pubkey.
    loaded_priv = load_private_key(priv_path)
    loaded_pub = load_public_key(pub_path)
    signature = sign_bytes(loaded_priv, b"roundtrip")
    assert verify_signature(loaded_pub, signature, b"roundtrip") is True


def test_load_private_key_missing_raises_missing_key(tmp_path: Path) -> None:
    with pytest.raises(MissingKey) as info:
        load_private_key(tmp_path / "absent.ed25519")
    assert "signrun init" in str(info.value)


def test_load_private_key_corrupt_raises_keyload_error(tmp_path: Path) -> None:
    p = tmp_path / "corrupt.ed25519"
    p.write_bytes(b"not a valid PEM file")
    with pytest.raises(KeyloadError):
        load_private_key(p)


def test_load_public_key_missing_raises_keyload_error(tmp_path: Path) -> None:
    with pytest.raises(KeyloadError):
        load_public_key(tmp_path / "absent.pub")


# ----- Public-key encoding -----


def test_public_key_raw_bytes_is_32_bytes() -> None:
    _, pub = generate_keypair()
    raw = public_key_to_raw_bytes(pub)
    assert isinstance(raw, bytes)
    assert len(raw) == 32


def test_public_key_spki_der_is_well_formed() -> None:
    _, pub = generate_keypair()
    der = public_key_to_spki_der(pub)
    assert isinstance(der, bytes)
    # SPKI for Ed25519 is 44 bytes; spec-fixed.
    assert len(der) == 44


def test_public_key_raw_roundtrip() -> None:
    _, pub = generate_keypair()
    raw = public_key_to_raw_bytes(pub)
    reconstructed = public_key_from_raw_bytes(raw)
    assert public_key_to_raw_bytes(reconstructed) == raw


def test_public_key_base64_raw_roundtrip() -> None:
    _, pub = generate_keypair()
    b64 = public_key_to_base64_raw(pub)
    assert isinstance(b64, str)
    reconstructed = public_key_from_base64_raw(b64)
    assert public_key_to_base64_raw(reconstructed) == b64


def test_public_key_from_raw_bytes_wrong_length() -> None:
    with pytest.raises(ValueError):
        public_key_from_raw_bytes(b"too short")
    with pytest.raises(ValueError):
        public_key_from_raw_bytes(b"x" * 33)


# ----- Fingerprint API -----


def test_fingerprint_format() -> None:
    _, pub = generate_keypair()
    fp = compute_fingerprint(pub)
    assert FINGERPRINT_RE.match(fp), f"Fingerprint {fp!r} does not match canonical format"
    assert fp.startswith("sha256:")
    # 'sha256:' + 64 hex chars = 71 chars total.
    assert len(fp) == 71


def test_fingerprint_is_deterministic() -> None:
    """The same public key always produces the same fingerprint."""
    priv, pub = generate_keypair()
    fp_1 = compute_fingerprint(pub)
    fp_2 = compute_fingerprint(pub)
    assert fp_1 == fp_2

    # Reloading the public key from disk also produces the same fingerprint.
    reconstructed = public_key_from_raw_bytes(public_key_to_raw_bytes(pub))
    assert compute_fingerprint(reconstructed) == fp_1


def test_fingerprint_distinguishes_distinct_keys() -> None:
    _, pub_1 = generate_keypair()
    _, pub_2 = generate_keypair()
    assert compute_fingerprint(pub_1) != compute_fingerprint(pub_2)


def test_parse_fingerprint_accepts_canonical() -> None:
    fp = "sha256:" + "a" * 64
    parsed = parse_fingerprint(fp)
    assert isinstance(parsed, bytes)
    assert len(parsed) == 32


@pytest.mark.parametrize(
    "malformed",
    [
        "",
        "sha256",
        "sha256:",
        "sha256:" + "a" * 63,  # too short
        "sha256:" + "a" * 65,  # too long
        "sha256:" + "A" * 64,  # uppercase rejected
        "SHA256:" + "a" * 64,  # uppercase prefix rejected
        "sha256:" + "g" * 64,  # non-hex
        "md5:" + "a" * 32,  # wrong algorithm
        "sha256-" + "a" * 64,  # wrong separator
        "a" * 64,  # no prefix
        "sha256: " + "a" * 63,  # space in fingerprint
    ],
)
def test_parse_fingerprint_rejects_malformed(malformed: str) -> None:
    with pytest.raises(ValueError):
        parse_fingerprint(malformed)


def test_parse_fingerprint_rejects_non_string() -> None:
    with pytest.raises(ValueError):
        parse_fingerprint(b"sha256:" + b"a" * 64)  # type: ignore[arg-type]


def test_compare_fingerprints_equal() -> None:
    _, pub = generate_keypair()
    fp = compute_fingerprint(pub)
    assert compare_fingerprints(fp, fp) is True


def test_compare_fingerprints_distinct() -> None:
    _, pub_1 = generate_keypair()
    _, pub_2 = generate_keypair()
    assert compare_fingerprints(compute_fingerprint(pub_1), compute_fingerprint(pub_2)) is False


def test_compare_fingerprints_rejects_malformed() -> None:
    """Compare validates canonical format before comparing (defends against attacks)."""
    valid = "sha256:" + "a" * 64
    with pytest.raises(ValueError):
        compare_fingerprints(valid, "not-a-fingerprint")
    with pytest.raises(ValueError):
        compare_fingerprints("not-a-fingerprint", valid)


# ----- Signing and verification -----


def test_sign_and_verify_roundtrip() -> None:
    priv, pub = generate_keypair()
    data = b"the quick brown fox jumps over the lazy dog"
    sig = sign_bytes(priv, data)
    assert isinstance(sig, bytes)
    assert len(sig) == 64  # Ed25519 signatures are 64 bytes
    assert verify_signature(pub, sig, data) is True


def test_verify_signature_tampered_signature_returns_false() -> None:
    priv, pub = generate_keypair()
    data = b"original-data"
    sig = sign_bytes(priv, data)
    # Flip a byte in the signature.
    tampered = bytearray(sig)
    tampered[0] ^= 0xFF
    assert verify_signature(pub, bytes(tampered), data) is False


def test_verify_signature_tampered_data_returns_false() -> None:
    priv, pub = generate_keypair()
    sig = sign_bytes(priv, b"original-data")
    assert verify_signature(pub, sig, b"different-data") is False


def test_verify_signature_wrong_key_returns_false() -> None:
    priv, _ = generate_keypair()
    _, wrong_pub = generate_keypair()
    sig = sign_bytes(priv, b"some-data")
    assert verify_signature(wrong_pub, sig, b"some-data") is False


def test_signing_is_deterministic_for_ed25519() -> None:
    """Ed25519 signatures are deterministic for the same key + message."""
    priv, _ = generate_keypair()
    data = b"deterministic-test"
    sig_1 = sign_bytes(priv, data)
    sig_2 = sign_bytes(priv, data)
    assert sig_1 == sig_2
