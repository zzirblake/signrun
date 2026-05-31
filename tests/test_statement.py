"""in-toto Statement v1 schema validation + canonical JSON."""

from __future__ import annotations

from typing import Any

import pytest

from signrun.exceptions import StatementSchemaError
from signrun.statement import (
    SIGNRUN_PREDICATE_TYPE,
    STATEMENT_TYPE,
    build_statement,
    is_signrun_predicate,
    parse_statement,
    serialize_statement,
    validate_statement_schema,
    validate_subject,
)

# ----- Constants -----


def test_statement_type_url() -> None:
    assert STATEMENT_TYPE == "https://in-toto.io/Statement/v1"


def test_signrun_predicate_type_pinned_to_corman_io() -> None:
    """The predicateType is anchored on corman.io for v0.1."""
    assert SIGNRUN_PREDICATE_TYPE == "https://corman.io/signrun/Provenance/v0.1"


# ----- build_statement -----


def _sample_subject() -> list[dict[str, Any]]:
    return [
        {"name": "outputs/result.json", "digest": {"sha256": "a" * 64}},
    ]


def _sample_predicate() -> dict[str, Any]:
    return {
        "run_id": "01234567-89ab-7def-8123-456789abcdef",
        "wrapper_version": "0.1.0",
    }


def test_build_statement_minimal() -> None:
    stmt = build_statement(_sample_subject(), _sample_predicate())
    assert stmt["_type"] == STATEMENT_TYPE
    assert stmt["predicateType"] == SIGNRUN_PREDICATE_TYPE
    assert stmt["subject"] == _sample_subject()
    assert stmt["predicate"] == _sample_predicate()


def test_build_statement_with_custom_predicate_type() -> None:
    stmt = build_statement(
        _sample_subject(),
        {"k": "v"},
        predicate_type="https://example.com/Custom/v1",
    )
    assert stmt["predicateType"] == "https://example.com/Custom/v1"


def test_build_statement_rejects_malformed_subject() -> None:
    with pytest.raises(StatementSchemaError):
        build_statement(subject=[{"name": "x"}], predicate={})  # missing digest


# ----- Canonical JSON serialization -----


def test_serialize_statement_is_byte_stable() -> None:
    stmt = build_statement(_sample_subject(), _sample_predicate())
    bytes_a = serialize_statement(stmt)
    bytes_b = serialize_statement(stmt)
    assert bytes_a == bytes_b


def test_serialize_statement_sorts_keys() -> None:
    """Canonical JSON sorts keys; rearranging the predicate input produces the same bytes."""
    pred_1 = {"a": 1, "b": 2, "c": 3}
    pred_2 = {"c": 3, "b": 2, "a": 1}

    stmt_1 = build_statement(_sample_subject(), pred_1)
    stmt_2 = build_statement(_sample_subject(), pred_2)

    assert serialize_statement(stmt_1) == serialize_statement(stmt_2)


def test_serialize_statement_no_whitespace() -> None:
    stmt = build_statement(_sample_subject(), {"k": "v"})
    out = serialize_statement(stmt)
    # No spaces after colons or commas.
    assert b": " not in out
    assert b", " not in out


def test_serialize_statement_unicode_preserved() -> None:
    """ensure_ascii=False preserves unicode literally rather than escaping."""
    pred = {"label": "café"}
    stmt = build_statement(_sample_subject(), pred)
    out = serialize_statement(stmt)
    # UTF-8 encoding of "café" is literally present in the output.
    assert "café".encode() in out
    # The ASCII-escape form 'é' is NOT present (we set ensure_ascii=False).
    assert b"\\u00e9" not in out


def test_serialize_then_parse_round_trip() -> None:
    stmt = build_statement(_sample_subject(), _sample_predicate())
    serialized = serialize_statement(stmt)
    parsed = parse_statement(serialized)
    assert parsed == stmt


def test_serialize_statement_validates_before_emitting() -> None:
    """serialize raises on malformed input rather than silently emitting bad JSON."""
    bad_stmt = {"_type": "wrong", "subject": [], "predicateType": "https://x", "predicate": {}}
    with pytest.raises(StatementSchemaError):
        serialize_statement(bad_stmt)


# ----- Schema validation: _type -----


def test_validate_rejects_non_dict() -> None:
    with pytest.raises(StatementSchemaError):
        validate_statement_schema("not-a-dict")
    with pytest.raises(StatementSchemaError):
        validate_statement_schema(None)
    with pytest.raises(StatementSchemaError):
        validate_statement_schema([])


def test_validate_rejects_wrong_type_url() -> None:
    stmt = build_statement(_sample_subject(), {})
    stmt["_type"] = "https://in-toto.io/Statement/v0.1"  # v0.1, not v1
    with pytest.raises(StatementSchemaError) as info:
        validate_statement_schema(stmt)
    assert "_type" in str(info.value)


@pytest.mark.parametrize("missing_field", ["_type", "subject", "predicateType", "predicate"])
def test_validate_rejects_missing_required_field(missing_field: str) -> None:
    stmt = build_statement(_sample_subject(), {})
    del stmt[missing_field]
    with pytest.raises(StatementSchemaError) as info:
        validate_statement_schema(stmt)
    assert missing_field in str(info.value)


# ----- Schema validation: predicateType -----


def test_validate_rejects_non_uri_predicate_type() -> None:
    stmt = build_statement(_sample_subject(), {})
    stmt["predicateType"] = "not-a-uri"
    with pytest.raises(StatementSchemaError):
        validate_statement_schema(stmt)


def test_validate_accepts_unknown_https_predicate_type() -> None:
    """Per in-toto spec, generic verifiers MAY treat unknown predicateTypes as opaque."""
    stmt = build_statement(_sample_subject(), {})
    stmt["predicateType"] = "https://example.com/UnknownPredicate/v3"
    validate_statement_schema(stmt)  # must not raise


def test_validate_rejects_non_string_predicate_type() -> None:
    stmt = build_statement(_sample_subject(), {})
    stmt["predicateType"] = 42  # type: ignore[assignment]
    with pytest.raises(StatementSchemaError):
        validate_statement_schema(stmt)


# ----- Schema validation: subject -----


def test_validate_rejects_empty_subject() -> None:
    stmt = build_statement(_sample_subject(), {})
    stmt["subject"] = []
    with pytest.raises(StatementSchemaError) as info:
        validate_statement_schema(stmt)
    assert "non-empty" in str(info.value)


def test_validate_rejects_subject_entry_missing_name() -> None:
    with pytest.raises(StatementSchemaError) as info:
        validate_subject([{"digest": {"sha256": "a" * 64}}])
    assert "name" in str(info.value)


def test_validate_rejects_subject_entry_missing_digest() -> None:
    with pytest.raises(StatementSchemaError) as info:
        validate_subject([{"name": "x"}])
    assert "digest" in str(info.value)


def test_validate_rejects_subject_with_empty_digest() -> None:
    with pytest.raises(StatementSchemaError) as info:
        validate_subject([{"name": "x", "digest": {}}])
    assert "at least one algorithm key" in str(info.value)


def test_validate_rejects_subject_entry_non_string_name() -> None:
    with pytest.raises(StatementSchemaError):
        validate_subject([{"name": 42, "digest": {"sha256": "a" * 64}}])


def test_validate_rejects_subject_digest_non_string_value() -> None:
    with pytest.raises(StatementSchemaError):
        validate_subject([{"name": "x", "digest": {"sha256": 12345}}])


def test_validate_accepts_subject_with_multiple_algorithms() -> None:
    """Subject digest object may carry multiple algorithm keys."""
    subject = [
        {
            "name": "x",
            "digest": {
                "sha256": "a" * 64,
                "sha512": "b" * 128,
            },
        }
    ]
    validate_subject(subject)  # must not raise


# ----- Predicate -----


def test_validate_rejects_non_dict_predicate() -> None:
    stmt = build_statement(_sample_subject(), {})
    stmt["predicate"] = ["not", "an", "object"]
    with pytest.raises(StatementSchemaError):
        validate_statement_schema(stmt)


# ----- Predicate type recognition -----


def test_is_signrun_predicate_true_for_canonical_url() -> None:
    stmt = build_statement(_sample_subject(), {})
    assert is_signrun_predicate(stmt) is True


def test_is_signrun_predicate_false_for_other_url() -> None:
    stmt = build_statement(
        _sample_subject(),
        {},
        predicate_type="https://example.com/Other/v1",
    )
    assert is_signrun_predicate(stmt) is False


def test_is_signrun_predicate_false_for_missing_field() -> None:
    """A malformed statement without predicateType returns False, not an exception."""
    stmt = {"_type": STATEMENT_TYPE, "subject": []}
    assert is_signrun_predicate(stmt) is False


# ----- parse_statement -----


def test_parse_statement_rejects_non_utf8() -> None:
    with pytest.raises(StatementSchemaError):
        parse_statement(b"\xff\xfe\xfd")


def test_parse_statement_rejects_malformed_json() -> None:
    with pytest.raises(StatementSchemaError):
        parse_statement(b"not json at all")


def test_parse_statement_rejects_valid_json_with_wrong_schema() -> None:
    """JSON parses but fails Statement schema validation."""
    with pytest.raises(StatementSchemaError):
        parse_statement(b'{"hello": "world"}')
