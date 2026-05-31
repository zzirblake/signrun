"""Pretty-print a manifest envelope + decoded Statement.

``signrun inspect`` does NOT verify -- it just makes the manifest legible. The
output is plain-text JSON with a two-section structure: envelope first, then
decoded Statement. Useful for "what does this manifest say" without running
the verification flow.
"""

from __future__ import annotations

import base64
import json
from io import StringIO
from pathlib import Path
from typing import Any

from signrun.dsse import validate_envelope_schema
from signrun.exceptions import EnvelopeSchemaError


def inspect_manifest(manifest_path: Path) -> str:
    """Return a pretty-printed multi-section text view of the manifest at ``manifest_path``.

    Raises ``EnvelopeSchemaError`` if the file is missing or malformed.
    """
    if not manifest_path.exists():
        raise EnvelopeSchemaError(f"Manifest not found at {manifest_path}")
    try:
        envelope = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as exc:
        raise EnvelopeSchemaError(
            f"Manifest at {manifest_path} is not valid JSON: {exc}"
        ) from exc

    return format_manifest(envelope)


def format_manifest(envelope: dict[str, Any]) -> str:
    """Format an envelope dict for human inspection.

    Validates envelope schema; on failure, prints a warning at the top and
    continues to render what is present so the user can see what's wrong.
    """
    buf = StringIO()
    schema_warning: str | None = None
    try:
        validate_envelope_schema(envelope)
    except EnvelopeSchemaError as exc:
        schema_warning = str(exc)

    if schema_warning:
        buf.write("WARNING: envelope schema invalid: ")
        buf.write(schema_warning)
        buf.write("\n\n")

    # Envelope section.
    buf.write("=== DSSE Envelope ===\n")
    buf.write(f"payloadType: {envelope.get('payloadType', '<missing>')}\n")
    sig_list = envelope.get("signatures") or []
    buf.write(f"signatures: {len(sig_list)}\n")
    for idx, sig in enumerate(sig_list):
        keyid = sig.get("keyid") if isinstance(sig, dict) else None
        buf.write(
            f"  [{idx}] keyid: {keyid if keyid else '<none -- informational only>'}\n"
        )

    # Statement section.
    buf.write("\n=== Decoded Statement ===\n")
    payload = envelope.get("payload")
    if not isinstance(payload, str):
        buf.write("(payload missing or non-string; cannot decode)\n")
        return buf.getvalue()

    try:
        payload_bytes = base64.b64decode(payload.encode("ascii"), validate=True)
        statement = json.loads(payload_bytes.decode("utf-8"))
    except (base64.binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as exc:
        buf.write(f"(payload base64/JSON decode failed: {exc})\n")
        return buf.getvalue()

    buf.write(json.dumps(statement, indent=2, sort_keys=True, ensure_ascii=False))
    buf.write("\n")

    # Quick-glance summary.
    predicate = statement.get("predicate", {}) if isinstance(statement, dict) else {}
    buf.write("\n=== Summary ===\n")
    buf.write(f"  predicateType:       {statement.get('predicateType', '<missing>')}\n")
    buf.write(f"  wrapper_version:     {predicate.get('wrapper_version', '<missing>')}\n")
    buf.write(f"  command:             {predicate.get('command', '<missing>')}\n")
    buf.write(f"  exit_code:           {predicate.get('exit_code', '<missing>')}\n")
    cap = predicate.get("capture_coverage", {}) if isinstance(predicate, dict) else {}
    buf.write("  capture_coverage:\n")
    for key, val in (cap.items() if isinstance(cap, dict) else []):
        buf.write(f"    {key}: {val}\n")
    pubkey = (
        predicate.get("verification_material", {})
        .get("public_key", {})
        .get("key_bytes_base64", "<missing>")
        if isinstance(predicate, dict)
        else "<missing>"
    )
    buf.write(f"  embedded_pubkey_b64: {pubkey}\n")

    return buf.getvalue()
