"""DSSE envelope construction, PAE encoding, verification."""

from __future__ import annotations

import base64

import pytest

from signrun.dsse import (
    build_envelope,
    compute_pae,
    decode_payload,
    validate_envelope_schema,
    verify_envelope,
)
from signrun.exceptions import EnvelopeSchemaError, SignatureInvalid
from signrun.sign import generate_keypair, sign_bytes

# ----- PAE encoding -----


def test_pae_format_matches_spec() -> None:
    """PAE for (type='', payload=b'') matches the documented format."""
    pae = compute_pae("", b"")
    assert pae == b"DSSEv1 0  0 "


def test_pae_format_short_inputs() -> None:
    """PAE for a short well-known input matches the byte-by-byte expected output."""
    pae = compute_pae("application/json", b"hello")
    expected = b"DSSEv1 16 application/json 5 hello"
    assert pae == expected


def test_pae_length_encoding_is_ascii_decimal() -> None:
    """Lengths in the PAE are ASCII decimal, not binary."""
    payload = b"x" * 1234
    pae = compute_pae("type/x", payload)
    assert b" 6 type/x 1234 " in pae


def test_pae_treats_bytes_and_bytearray_equivalently() -> None:
    pae_bytes = compute_pae("t", b"abc")
    pae_bytearray = compute_pae("t", bytearray(b"abc"))
    assert pae_bytes == pae_bytearray


def test_pae_payload_type_unicode() -> None:
    """Non-ASCII payload type bytes are UTF-8 encoded (length is byte length)."""
    payload_type = "type/café"
    pae = compute_pae(payload_type, b"")
    # 'type/café' UTF-8 = 'type/caf' (8 bytes) + 0xc3 0xa9 = 10 bytes total.
    assert pae.startswith(b"DSSEv1 10 type/caf\xc3\xa9 0 ")


def test_pae_rejects_non_string_type() -> None:
    with pytest.raises(TypeError):
        compute_pae(b"not-a-string", b"")  # type: ignore[arg-type]


def test_pae_rejects_non_bytes_payload() -> None:
    with pytest.raises(TypeError):
        compute_pae("type", "string-payload")  # type: ignore[arg-type]


# ----- Envelope construction + verification -----


def test_build_envelope_round_trip() -> None:
    priv, pub = generate_keypair()
    payload = b'{"hello":"world"}'

    envelope = build_envelope(payload, "application/json", priv)

    # Schema fields present.
    assert envelope["payloadType"] == "application/json"
    assert base64.b64decode(envelope["payload"]) == payload
    assert len(envelope["signatures"]) == 1
    assert "sig" in envelope["signatures"][0]
    assert "keyid" not in envelope["signatures"][0]  # default: omit keyid

    # Verify round-trip.
    decoded = verify_envelope(envelope, pub)
    assert decoded == payload


def test_build_envelope_with_keyid() -> None:
    priv, pub = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv, keyid="sha256:" + "a" * 64)
    assert envelope["signatures"][0]["keyid"] == "sha256:" + "a" * 64
    # keyid is informational; verification still succeeds.
    assert verify_envelope(envelope, pub) == b"payload"


def test_envelope_signature_is_over_pae_not_payload() -> None:
    """The signature must verify against the PAE, NOT the raw payload."""
    priv, pub = generate_keypair()
    payload = b"some-payload"
    envelope = build_envelope(payload, "type", priv)

    # Manually verify: PAE-signed bytes verify; raw-payload-signed bytes do not.
    sig_bytes = base64.b64decode(envelope["signatures"][0]["sig"])

    # Imported locally to avoid module-level dep on cryptography in tests.
    from cryptography.exceptions import InvalidSignature

    pae = compute_pae("type", payload)
    pub.verify(sig_bytes, pae)  # must not raise

    # If we had signed the raw payload instead, verifying against the payload
    # would succeed and verifying against the PAE would fail. Conversely, a
    # naive signature over payload should NOT verify against the PAE.
    naive_sig = sign_bytes(priv, payload)
    with pytest.raises(InvalidSignature):
        pub.verify(naive_sig, pae)


# ----- Verification failure modes -----


def test_verify_rejects_tampered_signature() -> None:
    priv, pub = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)

    # Flip a byte in the signature.
    sig_bytes = base64.b64decode(envelope["signatures"][0]["sig"])
    tampered = bytearray(sig_bytes)
    tampered[0] ^= 0xFF
    envelope["signatures"][0]["sig"] = base64.b64encode(bytes(tampered)).decode("ascii")

    with pytest.raises(SignatureInvalid):
        verify_envelope(envelope, pub)


def test_verify_rejects_tampered_payload() -> None:
    """Tampering with the payload after signing breaks PAE consistency."""
    priv, pub = generate_keypair()
    envelope = build_envelope(b"original", "type", priv)

    envelope["payload"] = base64.b64encode(b"tampered").decode("ascii")

    with pytest.raises(SignatureInvalid):
        verify_envelope(envelope, pub)


def test_verify_rejects_tampered_payload_type() -> None:
    """Changing the payloadType changes the PAE; signature must fail."""
    priv, pub = generate_keypair()
    envelope = build_envelope(b"payload", "type/original", priv)

    envelope["payloadType"] = "type/different"

    with pytest.raises(SignatureInvalid):
        verify_envelope(envelope, pub)


def test_verify_rejects_wrong_public_key() -> None:
    priv, _ = generate_keypair()
    _, wrong_pub = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)

    with pytest.raises(SignatureInvalid):
        verify_envelope(envelope, wrong_pub)


# ----- Forged keyid -----


def test_keyid_is_not_authoritative_for_verification() -> None:
    """Forged ``keyid`` does not affect cryptographic verification.

    DSSE keyid is informational and NOT part of the signed PAE. An attacker
    cannot impersonate a victim by stuffing the victim's fingerprint into
    keyid; verification still requires the actual signing key.
    """
    priv, pub = generate_keypair()
    _, victim_pub = generate_keypair()

    from signrun.sign import compute_fingerprint

    victim_fingerprint = compute_fingerprint(victim_pub)

    # Mallory signs with her own key but stuffs the victim's fingerprint into
    # keyid (a social-engineering attempt).
    envelope = build_envelope(b"payload", "type", priv, keyid=victim_fingerprint)
    assert envelope["signatures"][0]["keyid"] == victim_fingerprint

    # Verifying against Mallory's actual key succeeds (signature is hers).
    assert verify_envelope(envelope, pub) == b"payload"

    # Verifying against the victim's key fails (the victim did not sign this).
    with pytest.raises(SignatureInvalid):
        verify_envelope(envelope, victim_pub)


# ----- Schema validation -----


def test_validate_envelope_rejects_non_dict() -> None:
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema("not-a-dict")
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(["not", "a", "dict"])
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(None)


@pytest.mark.parametrize(
    "missing_field",
    ["payloadType", "payload", "signatures"],
)
def test_validate_envelope_rejects_missing_required_field(missing_field: str) -> None:
    priv, _ = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)
    del envelope[missing_field]
    with pytest.raises(EnvelopeSchemaError) as info:
        validate_envelope_schema(envelope)
    assert missing_field in str(info.value)


def test_validate_envelope_rejects_payload_type_wrong_name() -> None:
    """DSSE-canonical spelling is ``payloadType`` (camelCase), not ``payload_type``."""
    priv, _ = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)
    envelope["payload_type"] = envelope.pop("payloadType")
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(envelope)


def test_validate_envelope_rejects_empty_signatures() -> None:
    priv, _ = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)
    envelope["signatures"] = []
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(envelope)


def test_validate_envelope_rejects_non_string_payload_type() -> None:
    priv, _ = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)
    envelope["payloadType"] = 42  # type: ignore[assignment]
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(envelope)


def test_validate_envelope_rejects_signature_without_sig_field() -> None:
    priv, _ = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv)
    envelope["signatures"][0] = {"keyid": "x"}
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(envelope)


def test_validate_envelope_rejects_non_string_keyid() -> None:
    priv, _ = generate_keypair()
    envelope = build_envelope(b"payload", "type", priv, keyid="anchor")
    envelope["signatures"][0]["keyid"] = 42  # type: ignore[assignment]
    with pytest.raises(EnvelopeSchemaError):
        validate_envelope_schema(envelope)


def test_decode_payload_rejects_invalid_base64() -> None:
    """Even after schema check, base64 decode can fail; surface as EnvelopeSchemaError."""
    envelope = {
        "payloadType": "type",
        "payload": "not!!valid!!base64",
        "signatures": [{"sig": "AAAA"}],
    }
    with pytest.raises(EnvelopeSchemaError):
        decode_payload(envelope)


def test_decode_payload_round_trip() -> None:
    """Valid base64 decodes to the original bytes."""
    envelope = {
        "payloadType": "type",
        "payload": base64.b64encode(b"hello").decode("ascii"),
        "signatures": [{"sig": "AAAA"}],
    }
    assert decode_payload(envelope) == b"hello"


# ----- Multiple signatures -----


def test_envelope_with_multiple_signatures_at_least_one_must_verify() -> None:
    """When multiple signatures are present, verify succeeds if any one matches."""
    priv_a, pub_a = generate_keypair()
    priv_b, _ = generate_keypair()
    payload = b"shared-payload"

    envelope = build_envelope(payload, "type", priv_a)
    # Add a second (bogus) signature.
    bogus_sig = sign_bytes(priv_b, b"unrelated-bytes-not-pae")
    envelope["signatures"].append(
        {"sig": base64.b64encode(bogus_sig).decode("ascii")}
    )

    # Verify against pub_a still succeeds (first signature matches).
    assert verify_envelope(envelope, pub_a) == payload
