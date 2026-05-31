"""Exception hierarchy + exit-code wiring."""

from __future__ import annotations

import pytest

from signrun.exceptions import (
    AnchorMismatch,
    DriftDetected,
    EnvelopeSchemaError,
    InputInstabilityDetected,
    InterpreterUnavailable,
    KeyloadError,
    MissingKey,
    NoInputsDeclared,
    NoOutputsDeclared,
    RuntimeDrift,
    SignatureInvalid,
    SignrunError,
    StatementSchemaError,
    UntrustedSigner,
    WrapExecutionError,
)


def test_base_signrun_error_is_exception() -> None:
    assert issubclass(SignrunError, Exception)
    assert SignrunError.exit_code == 1


@pytest.mark.parametrize(
    ("cls", "expected_exit"),
    [
        (UntrustedSigner, 1),
        (DriftDetected, 2),
        (SignatureInvalid, 3),
        (AnchorMismatch, 4),
        (InputInstabilityDetected, 5),
        (RuntimeDrift, 6),
        (MissingKey, 10),
        (KeyloadError, 11),
        (EnvelopeSchemaError, 12),
        (StatementSchemaError, 13),
        (NoInputsDeclared, 14),
        (NoOutputsDeclared, 15),
        (InterpreterUnavailable, 16),
        (WrapExecutionError, 17),
    ],
)
def test_exit_codes_match_spec(cls: type[SignrunError], expected_exit: int) -> None:
    """Each concrete exception carries its documented exit code."""
    assert cls.exit_code == expected_exit


def test_all_concrete_exceptions_subclass_signrun_error() -> None:
    concrete = [
        UntrustedSigner,
        AnchorMismatch,
        DriftDetected,
        RuntimeDrift,
        InputInstabilityDetected,
        SignatureInvalid,
        MissingKey,
        KeyloadError,
        EnvelopeSchemaError,
        StatementSchemaError,
        NoInputsDeclared,
        NoOutputsDeclared,
        InterpreterUnavailable,
        WrapExecutionError,
    ]
    for cls in concrete:
        assert issubclass(cls, SignrunError), f"{cls.__name__} must subclass SignrunError"


def test_anchor_mismatch_carries_fingerprints() -> None:
    exc = AnchorMismatch(
        expected="sha256:" + "a" * 64,
        recomputed="sha256:" + "b" * 64,
    )
    assert exc.expected == "sha256:" + "a" * 64
    assert exc.recomputed == "sha256:" + "b" * 64
    assert "does not match" in str(exc)
    assert "sha256:" + "a" * 64 in str(exc)
    assert "sha256:" + "b" * 64 in str(exc)


def test_drift_detected_carries_class_and_paths() -> None:
    exc = DriftDetected(drift_class="input", paths=["data/a.csv", "data/b.csv"])
    assert exc.drift_class == "input"
    assert exc.paths == ["data/a.csv", "data/b.csv"]
    assert "input" in str(exc)
    assert "2 path" in str(exc)


def test_runtime_drift_carries_field() -> None:
    exc = RuntimeDrift(
        field="installed_packages_sha256",
        expected="abc...",
        actual="def...",
    )
    assert exc.field == "installed_packages_sha256"
    assert "abc..." in str(exc)
    assert "def..." in str(exc)


def test_input_instability_carries_paths() -> None:
    exc = InputInstabilityDetected(paths=["script.py", "data/in.csv"])
    assert exc.paths == ["script.py", "data/in.csv"]
    assert "2 declared artifact" in str(exc)


def test_exceptions_raise_and_catch() -> None:
    with pytest.raises(SignrunError) as info:
        raise UntrustedSigner("no anchor supplied")
    assert info.value.exit_code == 1
    assert isinstance(info.value, UntrustedSigner)


def test_exit_codes_are_distinct_across_concrete_exceptions() -> None:
    """No two concrete exceptions share an exit code."""
    concrete = [
        UntrustedSigner,
        AnchorMismatch,
        DriftDetected,
        RuntimeDrift,
        InputInstabilityDetected,
        SignatureInvalid,
        MissingKey,
        KeyloadError,
        EnvelopeSchemaError,
        StatementSchemaError,
        NoInputsDeclared,
        NoOutputsDeclared,
        InterpreterUnavailable,
        WrapExecutionError,
    ]
    codes = [cls.exit_code for cls in concrete]
    assert len(codes) == len(set(codes)), f"Duplicate exit codes detected: {codes}"
