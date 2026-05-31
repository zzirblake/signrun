"""Ed25519 key management, signing, verification, and fingerprint comparison.

All signrun cryptographic operations route through this module. The canonical
fingerprint format is ``sha256:<64 lowercase hex of SPKI DER>``, derived by
computing the SHA256 of the DER-encoded SubjectPublicKeyInfo (SPKI) of the
Ed25519 public key.

Key handling:

- ``generate_keypair`` produces a fresh Ed25519 private key.
- ``save_keypair`` writes PEM files at the requested paths with permissions
  0600 (private) and 0644 (public).
- ``load_private_key`` raises ``MissingKey`` if the file is absent and
  ``KeyloadError`` if it is present but unreadable or corrupt.

The fingerprint API exists separately from raw signing so that ``verify`` can
compare an externally-supplied anchor against the fingerprint *recomputed from
the manifest's embedded pubkey bytes*, never against the DSSE envelope's
``keyid`` field (which is informational and attacker-controllable).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from signrun.exceptions import KeyloadError, MissingKey

FINGERPRINT_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
"""Canonical fingerprint format: 'sha256:' + 64 lowercase hex characters."""


# ----- Key generation, save, and load -----


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 keypair."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def save_keypair(
    private_key: Ed25519PrivateKey,
    public_key: Ed25519PublicKey,
    private_path: str | Path,
    public_path: str | Path,
) -> None:
    """Persist a keypair to disk as PEM files.

    Private key is written with mode 0600; public key with mode 0644. Parent
    directories are created if they do not exist.
    """
    private_path = Path(private_path)
    public_path = Path(public_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Create the private key 0600 from the start (not write-then-chmod) so it
    # never exists under a broader umask; chmod covers the overwrite case.
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(private_pem)
    os.chmod(private_path, 0o600)
    public_path.write_bytes(public_pem)
    os.chmod(public_path, 0o644)


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file.

    Raises ``MissingKey`` if the file does not exist. Raises ``KeyloadError``
    if the file exists but cannot be parsed as a PEM-encoded Ed25519 private
    key.
    """
    path = Path(path)
    if not path.exists():
        raise MissingKey(
            f"Private key not found at {path}. Run 'signrun init' to generate a keypair."
        )
    try:
        pem_bytes = path.read_bytes()
        loaded = serialization.load_pem_private_key(pem_bytes, password=None)
    except (OSError, ValueError) as exc:
        raise KeyloadError(f"Cannot read private key at {path}: {exc}") from exc

    if not isinstance(loaded, Ed25519PrivateKey):
        raise KeyloadError(
            f"Private key at {path} is not Ed25519 "
            f"(got {type(loaded).__name__}); only Ed25519 is supported in v0.1."
        )
    return loaded


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM file.

    Raises ``KeyloadError`` if the file is missing, unreadable, or not an
    Ed25519 public key.
    """
    path = Path(path)
    try:
        pem_bytes = path.read_bytes()
        loaded = serialization.load_pem_public_key(pem_bytes)
    except (OSError, ValueError) as exc:
        raise KeyloadError(f"Cannot read public key at {path}: {exc}") from exc

    if not isinstance(loaded, Ed25519PublicKey):
        raise KeyloadError(
            f"Public key at {path} is not Ed25519 "
            f"(got {type(loaded).__name__}); only Ed25519 is supported in v0.1."
        )
    return loaded


# ----- Public-key encoding utilities -----


def public_key_to_spki_der(public_key: Ed25519PublicKey) -> bytes:
    """Return the DER-encoded SubjectPublicKeyInfo of an Ed25519 public key."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_to_raw_bytes(public_key: Ed25519PublicKey) -> bytes:
    """Return the 32-byte raw Ed25519 public key.

    Useful for embedding in the manifest's
    ``verification_material.public_key.key_bytes_base64`` field after
    base64-encoding.
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_from_raw_bytes(raw_bytes: bytes) -> Ed25519PublicKey:
    """Reconstruct an Ed25519 public key from its 32-byte raw form.

    Raises ``ValueError`` if ``raw_bytes`` is not 32 bytes.
    """
    if len(raw_bytes) != 32:
        raise ValueError(
            f"Ed25519 raw public key must be 32 bytes, got {len(raw_bytes)}"
        )
    return Ed25519PublicKey.from_public_bytes(raw_bytes)


def public_key_to_base64_raw(public_key: Ed25519PublicKey) -> str:
    """Return the base64-encoded 32-byte raw public key (for manifest embedding)."""
    return base64.b64encode(public_key_to_raw_bytes(public_key)).decode("ascii")


def public_key_from_base64_raw(b64: str) -> Ed25519PublicKey:
    """Decode a base64-encoded raw Ed25519 public key from a manifest field."""
    raw_bytes = base64.b64decode(b64.encode("ascii"))
    return public_key_from_raw_bytes(raw_bytes)


# ----- Fingerprint API -----


def compute_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Compute the canonical signrun fingerprint of an Ed25519 public key.

    Format: ``sha256:<64 lowercase hex chars>`` where the SHA256 is computed
    over the DER-encoded SubjectPublicKeyInfo of the public key.
    """
    spki_der = public_key_to_spki_der(public_key)
    return "sha256:" + hashlib.sha256(spki_der).hexdigest()


def parse_fingerprint(fingerprint: str) -> bytes:
    """Validate the canonical fingerprint format and return the 32-byte digest.

    Raises ``ValueError`` if ``fingerprint`` does not match
    ``^sha256:[0-9a-f]{64}$``. Rejecting malformed input before any verification
    work begins prevents homoglyph and prefix-confusion attacks.
    """
    if not isinstance(fingerprint, str):
        raise ValueError(
            f"Fingerprint must be a string in 'sha256:<64-hex>' format, "
            f"got {type(fingerprint).__name__}"
        )
    if not FINGERPRINT_RE.match(fingerprint):
        raise ValueError(
            f"Fingerprint must match the canonical format "
            f"'sha256:<64 lowercase hex characters>', got {fingerprint!r}"
        )
    return bytes.fromhex(fingerprint[len("sha256:") :])


def compare_fingerprints(expected: str, computed: str) -> bool:
    """Constant-time comparison of two canonical fingerprints.

    Both inputs are validated against the canonical format first. Returns
    True if they refer to the same key, False otherwise. Constant-time
    comparison defends against timing side-channels.

    Raises ``ValueError`` if either input is malformed.
    """
    expected_bytes = parse_fingerprint(expected)
    computed_bytes = parse_fingerprint(computed)
    return hmac.compare_digest(expected_bytes, computed_bytes)


# ----- Signing and verification -----


def sign_bytes(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    """Produce an Ed25519 signature over ``data``.

    Returns the raw 64-byte signature. For DSSE, ``data`` is the PAE bytes,
    not the raw payload (see ``signrun.dsse``).
    """
    return private_key.sign(data)


def verify_signature(public_key: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    """Verify an Ed25519 signature.

    Returns True on success, False on failure. Never raises on signature
    verification failure (the boolean return is the contract); upstream code
    raises ``SignatureInvalid`` after this returns False if the failure should
    abort.
    """
    try:
        public_key.verify(signature, data)
    except InvalidSignature:
        return False
    return True
