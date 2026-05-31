"""Exception hierarchy for signrun.

Each concrete exception class carries an ``exit_code`` class attribute that the
CLI dispatcher uses to set the process exit code. Exit-code conventions:

- 0 = trusted signer verified, or self-consistent with --allow-untrusted
- 1 = signer untrusted, no anchor supplied
- 2 = artifact drift detected
- 3 = signature invalid
- 4 = anchor supplied but mismatch
- 5 = input instability (TOCTOU) detected
- 6 = runtime drift under --strict-runtime

Codes 7-9 are reserved for future use. Codes 10+ are operational errors
(missing keys, malformed envelopes, etc.).
"""

from __future__ import annotations


class SignrunError(Exception):
    """Base exception for signrun.

    Never raised directly. Subclasses carry ``exit_code`` for CLI dispatch.
    """

    exit_code: int = 1


# ----- Cryptographic / envelope / signature errors -----


class SignatureInvalid(SignrunError):
    """DSSE PAE signature does not verify against the embedded public key."""

    exit_code = 3


class UntrustedSigner(SignrunError):
    """Signature valid, but no external trust anchor was supplied.

    Envelope self-consistency check passed; the verifier did not provide
    ``--pubkey`` or ``--fingerprint``, so the signer cannot be considered
    trusted. ``--allow-untrusted`` downgrades the CLI exit to 0.
    """

    exit_code = 1


class AnchorMismatch(SignrunError):
    """External trust anchor supplied but does not match recomputed fingerprint.

    The verifier supplied ``--pubkey`` or ``--fingerprint``; the value did NOT
    match the fingerprint recomputed from the manifest's embedded pubkey bytes.
    """

    exit_code = 4

    def __init__(self, expected: str, recomputed: str, *, message: str | None = None):
        self.expected = expected
        self.recomputed = recomputed
        if message is None:
            message = (
                f"Trust anchor mismatch: supplied fingerprint {expected!r} "
                f"does not match recomputed fingerprint {recomputed!r}"
            )
        super().__init__(message)


# ----- Drift detection -----


class DriftDetected(SignrunError):
    """One or more artifact hashes do not match the manifest's claims.

    Carries ``drift_class`` (one of ``"input"``, ``"output"``, ``"code"``,
    ``"command"``) and ``paths`` (the artifacts that drifted).
    """

    exit_code = 2

    def __init__(
        self,
        drift_class: str,
        paths: list[str],
        *,
        message: str | None = None,
    ):
        self.drift_class = drift_class
        self.paths = list(paths)
        if message is None:
            message = (
                f"Drift detected (class={drift_class}): "
                f"{len(paths)} path(s) differ from manifest"
            )
        super().__init__(message)


class RuntimeDrift(SignrunError):
    """Runtime-field drift detected; informational unless ``--strict-runtime``.

    Default exit code is 0 (verify continues to succeed if no artifact drift
    is present). ``--strict-runtime`` escalates to exit 6.
    """

    exit_code = 6

    def __init__(self, field: str, expected: str, actual: str, *, message: str | None = None):
        self.field = field
        self.expected = expected
        self.actual = actual
        if message is None:
            message = (
                f"Runtime drift on {field!r}: manifest={expected!r}, "
                f"current environment={actual!r}"
            )
        super().__init__(message)


class InputInstabilityDetected(SignrunError):
    """A declared input or the entrypoint script changed bytes during execution.

    Pre-run and post-run hashes differ. By default, ``wrap`` refuses to emit a
    manifest. ``--allow-unstable-inputs`` downgrades to manifest emission with
    ``capture_coverage.input_stability == "unstable_run"``.
    """

    exit_code = 5

    def __init__(self, paths: list[str], *, message: str | None = None):
        self.paths = list(paths)
        if message is None:
            message = (
                f"Input instability detected: {len(paths)} declared artifact(s) "
                f"changed bytes during execution"
            )
        super().__init__(message)


# ----- Key / file errors -----


class MissingKey(SignrunError):
    """Private key file is absent. Run ``signrun init`` first."""

    exit_code = 10


class KeyloadError(SignrunError):
    """Private key file is present but unreadable or corrupt."""

    exit_code = 11


# ----- Schema errors -----


class EnvelopeSchemaError(SignrunError):
    """DSSE envelope is malformed (missing required fields, wrong types, etc.)."""

    exit_code = 12


class StatementSchemaError(SignrunError):
    """in-toto Statement is malformed (missing required fields, wrong types, etc.)."""

    exit_code = 13


# ----- Declaration / interpreter / wrap errors -----


class NoInputsDeclared(SignrunError):
    """``signrun wrap`` invoked without declared inputs and without ``--allow-no-inputs``."""

    exit_code = 14


class NoOutputsDeclared(SignrunError):
    """``signrun wrap`` invoked without declared outputs and without ``--allow-discovered-outputs``."""

    exit_code = 15


class InterpreterUnavailable(SignrunError):
    """The target interpreter cannot import ``signrun._trace``.

    signrun must be installed in the same Python environment as the wrapped
    pipeline. If ``--interpreter`` was passed, the supplied path's environment
    does not have signrun installed.
    """

    exit_code = 16


class WrapExecutionError(SignrunError):
    """The wrapped subprocess crashed.

    A manifest is still emitted with ``exit_code != 0`` recorded; this
    exception is raised to surface the underlying failure to the caller.
    """

    exit_code = 17
