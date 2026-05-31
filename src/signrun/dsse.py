"""DSSE envelope construction, signing, and verification.

Implements the Dead Simple Signing Envelope per
https://github.com/secure-systems-lab/dsse/blob/master/envelope.md and
https://github.com/secure-systems-lab/dsse/blob/master/protocol.md.

Key invariants enforced here:

1. The signature is over the Pre-Authentication Encoding (PAE), NOT the raw
   payload bytes. PAE has the form::

       b"DSSEv1 " + len(payloadType_bytes) + b" " + payloadType_bytes
                  + b" " + len(payload_bytes) + b" " + payload_bytes

   where lengths are ASCII-decimal byte lengths.

2. The envelope ``payload`` field is base64(raw payload bytes); the raw
   payload bytes are what enter the PAE, not the base64 string.

3. The envelope ``signatures[i].keyid`` field is informational. It is NOT
   covered by the PAE and an attacker can stuff any string into it without
   invalidating the signature. ``signrun.verify`` recomputes the fingerprint
   from the in-toto Statement's ``verification_material.public_key`` (which IS
   inside the signed payload) and ignores ``keyid`` for trust decisions.
"""

from __future__ import annotations

import base64
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from signrun.exceptions import EnvelopeSchemaError, SignatureInvalid
from signrun.sign import sign_bytes, verify_signature

# Required top-level envelope fields per DSSE envelope.md.
REQUIRED_ENVELOPE_FIELDS = ("payloadType", "payload", "signatures")

# Required per-signature fields. ``keyid`` is OPTIONAL per spec.
REQUIRED_SIGNATURE_FIELDS = ("sig",)


def compute_pae(payload_type: str, payload: bytes) -> bytes:
    """Return the DSSE Pre-Authentication Encoding for a (type, payload) pair.

    PAE format (per DSSE protocol.md):

        b"DSSEv1 " + len(type) + b" " + type + b" " + len(payload) + b" " + payload

    Lengths are ASCII-decimal byte lengths (e.g. b"42", not b"\\x2a"). The
    payload bytes are the RAW pre-base64 bytes, not the base64-encoded string.
    """
    if not isinstance(payload_type, str):
        raise TypeError(f"payload_type must be str, got {type(payload_type).__name__}")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError(f"payload must be bytes, got {type(payload).__name__}")

    type_bytes = payload_type.encode("utf-8")
    payload_bytes = bytes(payload)

    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def build_envelope(
    payload: bytes,
    payload_type: str,
    private_key: Ed25519PrivateKey,
    *,
    keyid: str | None = None,
) -> dict[str, Any]:
    """Build a DSSE envelope by signing the PAE of ``(payload_type, payload)``.

    Returns a dict ready to be serialized to JSON. ``keyid`` is optional; if
    provided, it is included in ``signatures[0].keyid`` purely as a verifier
    hint -- it does NOT affect the cryptographic verification (see module
    docstring point 3).
    """
    pae = compute_pae(payload_type, payload)
    signature = sign_bytes(private_key, pae)

    envelope: dict[str, Any] = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "sig": base64.b64encode(signature).decode("ascii"),
            }
        ],
    }
    if keyid is not None:
        envelope["signatures"][0]["keyid"] = keyid

    return envelope


def validate_envelope_schema(envelope: Any) -> None:
    """Raise ``EnvelopeSchemaError`` if ``envelope`` is not a well-formed DSSE envelope.

    Checks structure only -- does not verify any signature.
    """
    if not isinstance(envelope, dict):
        raise EnvelopeSchemaError(
            f"Envelope must be a JSON object, got {type(envelope).__name__}"
        )

    for field in REQUIRED_ENVELOPE_FIELDS:
        if field not in envelope:
            raise EnvelopeSchemaError(f"Envelope missing required field {field!r}")

    if not isinstance(envelope["payloadType"], str):
        raise EnvelopeSchemaError(
            f"payloadType must be a string, got {type(envelope['payloadType']).__name__}"
        )
    if not isinstance(envelope["payload"], str):
        raise EnvelopeSchemaError(
            f"payload must be a base64 string, got {type(envelope['payload']).__name__}"
        )
    if not isinstance(envelope["signatures"], list):
        raise EnvelopeSchemaError(
            f"signatures must be a list, got {type(envelope['signatures']).__name__}"
        )
    if not envelope["signatures"]:
        raise EnvelopeSchemaError("signatures list must be non-empty")

    for idx, sig in enumerate(envelope["signatures"]):
        if not isinstance(sig, dict):
            raise EnvelopeSchemaError(
                f"signatures[{idx}] must be an object, got {type(sig).__name__}"
            )
        for field in REQUIRED_SIGNATURE_FIELDS:
            if field not in sig:
                raise EnvelopeSchemaError(
                    f"signatures[{idx}] missing required field {field!r}"
                )
        if not isinstance(sig["sig"], str):
            raise EnvelopeSchemaError(
                f"signatures[{idx}].sig must be a base64 string, "
                f"got {type(sig['sig']).__name__}"
            )
        # keyid is optional; if present, must be a string.
        if "keyid" in sig and not isinstance(sig["keyid"], str):
            raise EnvelopeSchemaError(
                f"signatures[{idx}].keyid must be a string if present, "
                f"got {type(sig['keyid']).__name__}"
            )


def decode_payload(envelope: dict[str, Any]) -> bytes:
    """Decode the base64 payload field of an envelope.

    Schema must have been validated first via ``validate_envelope_schema``.
    Raises ``EnvelopeSchemaError`` if the payload is not valid base64.
    """
    try:
        return base64.b64decode(envelope["payload"].encode("ascii"), validate=True)
    except (base64.binascii.Error, ValueError) as exc:
        raise EnvelopeSchemaError(f"Envelope payload is not valid base64: {exc}") from exc


def verify_envelope(envelope: dict[str, Any], public_key: Ed25519PublicKey) -> bytes:
    """Verify a DSSE envelope's signature and return the decoded payload bytes.

    Validates envelope structure, recomputes the PAE, verifies the signature
    against ``public_key`` (which the caller obtains from the in-toto Statement's
    ``verification_material``, NOT from the envelope's ``keyid``), and returns
    the raw payload bytes on success.

    Raises:
        EnvelopeSchemaError: envelope is malformed.
        SignatureInvalid: at least one signature was present but none verified.
    """
    validate_envelope_schema(envelope)
    payload_bytes = decode_payload(envelope)
    pae = compute_pae(envelope["payloadType"], payload_bytes)

    last_error: str | None = None
    for idx, sig_entry in enumerate(envelope["signatures"]):
        try:
            sig_bytes = base64.b64decode(sig_entry["sig"].encode("ascii"), validate=True)
        except (base64.binascii.Error, ValueError) as exc:
            last_error = f"signatures[{idx}].sig is not valid base64: {exc}"
            continue
        if verify_signature(public_key, sig_bytes, pae):
            return payload_bytes
        last_error = f"signatures[{idx}] did not verify against the supplied public key"

    raise SignatureInvalid(
        last_error
        or "No signatures in envelope verified against the supplied public key"
    )
