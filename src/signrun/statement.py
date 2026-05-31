"""in-toto Statement v1 construction, schema validation, and canonical JSON.

Implements in-toto Statement v1 per
https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md.

The Statement is the payload inside a DSSE envelope. Its top-level fields are
``_type``, ``subject``, ``predicateType``, and ``predicate``. signrun's
predicateType is ``https://corman.io/signrun/Provenance/v0.1``, where the
predicate schema is published.

**Canonicalization (v0.1 spec).** Serialization uses Python's
``json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)``,
producing UTF-8 bytes with the following properties:

    * Object members are sorted lexicographically by key (CPython's str sort).
    * No whitespace after ``:`` or ``,``.
    * No insignificant whitespace.
    * Non-ASCII characters are emitted as their UTF-8 bytes, not as
      ``\\u00xx`` escapes.

This is NOT strictly RFC 8785 JCS. JCS additionally specifies number
canonicalization (ECMAScript ToString rules, no negative zero) and
specific Unicode escaping that Python's json module does not follow.
v0.1's predicate intentionally avoids floats in semantically-significant
positions (all numeric fields are integers: ``exit_code``, ``duration_ms``,
``size``), so the gap between our serialization and JCS does not surface in
practice. v0.2 may adopt RFC 8785 via a dedicated dependency if cross-tool
compatibility requires it; in that event the predicateType URL bumps to
``/v0.2`` so existing manifests stay valid against the v0.1 verifier.
"""

from __future__ import annotations

import json
from typing import Any

from signrun.exceptions import StatementSchemaError

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
"""in-toto Statement v1 _type URL."""

SIGNRUN_PREDICATE_TYPE = "https://corman.io/signrun/Provenance/v0.1"
"""signrun's predicateType URL for v0.1.

The schema document is published at this URL.
"""

REQUIRED_STATEMENT_FIELDS = ("_type", "subject", "predicateType", "predicate")


def build_statement(
    subject: list[dict[str, Any]],
    predicate: dict[str, Any],
    *,
    predicate_type: str = SIGNRUN_PREDICATE_TYPE,
) -> dict[str, Any]:
    """Construct an in-toto Statement v1.

    ``subject`` is the list of artifacts the attestation is about (for signrun:
    declared outputs, or discovered outputs in ``--allow-discovered-outputs``
    mode). Each entry must be ``{"name": str, "digest": {<algo>: <hex>}}``.

    Raises ``StatementSchemaError`` if subject entries are malformed.
    """
    validate_subject(subject)
    return {
        "_type": STATEMENT_TYPE,
        "subject": list(subject),
        "predicateType": predicate_type,
        "predicate": predicate,
    }


def serialize_statement(statement: dict[str, Any]) -> bytes:
    """Serialize a Statement to canonical-JSON bytes for PAE construction.

    Uses sorted keys, no insignificant whitespace, UTF-8 encoded. The output is
    byte-stable across CPython 3.10-3.13 for the field types signrun uses.

    Raises ``StatementSchemaError`` if the statement does not pass schema
    validation.
    """
    validate_statement_schema(statement)
    return json.dumps(
        statement,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def parse_statement(payload_bytes: bytes) -> dict[str, Any]:
    """Deserialize and validate canonical-JSON Statement bytes.

    Raises ``StatementSchemaError`` on JSON parse failure or schema violation.
    """
    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StatementSchemaError(f"Failed to parse Statement JSON: {exc}") from exc
    validate_statement_schema(statement)
    return statement


def validate_statement_schema(statement: Any) -> None:
    """Raise ``StatementSchemaError`` if ``statement`` is not a well-formed Statement v1.

    Checks structural conformance to the in-toto Statement v1 spec. Does not
    validate predicate-specific fields; that is the responsibility of the
    predicate consumer (verifiers may treat unknown predicateTypes as opaque
    per the in-toto spec).
    """
    if not isinstance(statement, dict):
        raise StatementSchemaError(
            f"Statement must be a JSON object, got {type(statement).__name__}"
        )

    for field in REQUIRED_STATEMENT_FIELDS:
        if field not in statement:
            raise StatementSchemaError(f"Statement missing required field {field!r}")

    if statement["_type"] != STATEMENT_TYPE:
        raise StatementSchemaError(
            f"Statement _type must be {STATEMENT_TYPE!r}, got {statement['_type']!r}"
        )

    if not isinstance(statement["subject"], list):
        raise StatementSchemaError(
            f"Statement subject must be a list, got {type(statement['subject']).__name__}"
        )
    if not statement["subject"]:
        raise StatementSchemaError("Statement subject list must be non-empty")
    validate_subject(statement["subject"])

    if not isinstance(statement["predicateType"], str):
        raise StatementSchemaError(
            f"Statement predicateType must be a string, "
            f"got {type(statement['predicateType']).__name__}"
        )
    if not statement["predicateType"].startswith(("http://", "https://")):
        raise StatementSchemaError(
            f"Statement predicateType must be a URI (http/https), "
            f"got {statement['predicateType']!r}"
        )

    if not isinstance(statement["predicate"], dict):
        raise StatementSchemaError(
            f"Statement predicate must be an object, "
            f"got {type(statement['predicate']).__name__}"
        )


def validate_subject(subject: list[Any]) -> None:
    """Raise ``StatementSchemaError`` if ``subject`` does not match the v1 schema.

    Each entry must be ``{"name": str, "digest": {<algo>: <lowercase-hex>}}``.
    At least one digest algorithm must be present per entry. signrun emits
    ``sha256`` digests; verifiers should accept other algorithms as opaque
    (we validate only structural well-formedness, not the algorithm itself).
    """
    if not isinstance(subject, list):
        raise StatementSchemaError(
            f"subject must be a list, got {type(subject).__name__}"
        )
    for idx, entry in enumerate(subject):
        if not isinstance(entry, dict):
            raise StatementSchemaError(
                f"subject[{idx}] must be an object, got {type(entry).__name__}"
            )
        if "name" not in entry:
            raise StatementSchemaError(f"subject[{idx}] missing 'name' field")
        if not isinstance(entry["name"], str):
            raise StatementSchemaError(
                f"subject[{idx}].name must be a string, "
                f"got {type(entry['name']).__name__}"
            )
        if "digest" not in entry:
            raise StatementSchemaError(f"subject[{idx}] missing 'digest' field")
        if not isinstance(entry["digest"], dict):
            raise StatementSchemaError(
                f"subject[{idx}].digest must be an object, "
                f"got {type(entry['digest']).__name__}"
            )
        if not entry["digest"]:
            raise StatementSchemaError(
                f"subject[{idx}].digest must contain at least one algorithm key"
            )
        for algo, digest_value in entry["digest"].items():
            if not isinstance(digest_value, str):
                raise StatementSchemaError(
                    f"subject[{idx}].digest[{algo!r}] must be a hex string, "
                    f"got {type(digest_value).__name__}"
                )


def is_signrun_predicate(statement: dict[str, Any]) -> bool:
    """True if the statement's predicateType is signrun's URL.

    Useful for verifiers deciding whether to apply signrun-specific predicate
    validation. Other tools may produce statements with different
    predicateTypes; signrun verifiers should still verify signatures and
    subject digests regardless (per in-toto spec).
    """
    return statement.get("predicateType") == SIGNRUN_PREDICATE_TYPE
