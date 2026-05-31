"""Manifest verification: trust state + artifact drift + runtime drift.

The three verification states:

- ``signature_invalid``: DSSE signature does not verify against the embedded
  pubkey. Exit 3.
- ``signer_untrusted``: signature self-consistent, but no external trust
  anchor was supplied (or the supplied anchor mismatched). Exit 1 by default;
  exit 4 specifically on anchor mismatch; ``--allow-untrusted`` downgrades the
  no-anchor case to exit 0.
- ``trusted_verified``: external anchor (``--pubkey`` or ``--fingerprint``)
  matched the fingerprint recomputed from the manifest's embedded pubkey
  bytes. The recomputation is done from ``predicate.verification_material.
  public_key.key_bytes_base64`` and NEVER from the envelope's ``keyid`` field
  (which is unsigned and attacker-controllable; see §1.4).

Artifact drift is HARD-FAIL by default (declared_inputs, declared_outputs,
code, imported_modules). Runtime drift (installed_packages, dependency spec,
lockfile, platform) is INFORMATIONAL by default; ``--strict-runtime``
escalates to exit 6.

Manifests with ``capture_coverage.input_stability == "unstable_run"`` are
explicitly refused for attribution claims regardless of other state, because
the run's inputs cannot be trusted to match what the script actually consumed.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from signrun.deps import (
    compute_dependency_spec_sha256,
    compute_installed_packages_sha256,
    compute_lockfile_info,
)
from signrun.dsse import decode_payload, validate_envelope_schema, verify_envelope
from signrun.exceptions import (
    AnchorMismatch,
    DriftDetected,
    EnvelopeSchemaError,
    SignatureInvalid,
    StatementSchemaError,
    UntrustedSigner,
)
from signrun.hash import sha256_file
from signrun.paths import resolve_under_workspace
from signrun.sign import (
    compare_fingerprints,
    compute_fingerprint,
    load_public_key,
    public_key_from_base64_raw,
)
from signrun.statement import SIGNRUN_PREDICATE_TYPE, is_signrun_predicate, parse_statement

# No file-size cap: the S_ISREG check in resolve_under_workspace already
# rejects FIFOs, devices, and other pseudo-files (the only DoS surface a cap
# would address), and untrusted manifests skip artifact reads entirely. Real
# files of any size hash via streaming 1 MB chunks. A cap would break
# legitimate multi-TB scientific datasets and capture/verify symmetry.

# Synthetic-marker subject; mirrors signrun.wrap.EXECUTION_FAILED_MARKER.
EXECUTION_FAILED_MARKER = "<execution_failed>"


class TrustState(str, Enum):
    """The three verification states for the CLI to surface."""

    TRUSTED_VERIFIED = "trusted-verified"
    SIGNER_UNTRUSTED = "signer-untrusted"
    SIGNATURE_INVALID = "signature-invalid"


@dataclass
class ArtifactDrift:
    """One drifted artifact: where it lives, what the manifest expected, what we found."""

    drift_class: str  # "input" | "output" | "code" | "imported_module"
    path: str
    expected_sha256: str | None
    actual_sha256: str | None
    reason: str  # "modified" | "missing" | "added"


@dataclass
class RuntimeDriftEntry:
    """One informational runtime-field drift."""

    field: str  # e.g. "installed_packages_sha256"
    expected: str | None
    actual: str | None


@dataclass
class VerifyResult:
    """Aggregate verification outcome.

    The CLI maps ``.exit_code`` to the process exit and uses ``.trust_state``,
    ``.artifact_drifts``, and ``.runtime_drifts`` to produce human-readable
    output.
    """

    trust_state: TrustState
    recomputed_fingerprint: str
    supplied_fingerprint: str | None
    artifact_drifts: list[ArtifactDrift] = field(default_factory=list)
    runtime_drifts: list[RuntimeDriftEntry] = field(default_factory=list)
    unstable_run: bool = False
    failed_run: bool = False
    # True when artifact-drift checks were skipped because the signer was
    # untrusted and ``check_untrusted_artifacts`` was not set. Untrusted
    # manifests must not induce arbitrary local reads (even within the
    # workspace) by default.
    artifact_checks_skipped: bool = False
    # When the user passes --strict-runtime, runtime drifts contribute to exit code.
    strict_runtime: bool = False
    # When the user passes --allow-untrusted, signer-untrusted downgrades to 0.
    allow_untrusted: bool = False
    # When the user passes --allow-failed-run, trusted-verified failed-run
    # records downgrade exit 7 to 0. By default a failure record returns a
    # distinct non-zero exit so automation (`signrun verify && deploy`) does
    # not proceed on a known-failed wrapped run.
    allow_failed_run: bool = False

    @property
    def has_artifact_drift(self) -> bool:
        return bool(self.artifact_drifts)

    @property
    def has_runtime_drift(self) -> bool:
        return bool(self.runtime_drifts)

    @property
    def exit_code(self) -> int:  # noqa: PLR0911 -- exit-code dispatch
        # Signature invalid is the lowest gate; takes precedence.
        if self.trust_state is TrustState.SIGNATURE_INVALID:
            return 3
        # Artifact drift is HARD-FAIL regardless of trust state.
        if self.has_artifact_drift:
            return 2
        # Runtime drift under --strict-runtime escalates.
        if self.strict_runtime and self.has_runtime_drift:
            return 6
        # unstable_run manifests are explicitly refused for attribution.
        if self.unstable_run:
            return 5
        # Anchor mismatch -- explicitly distinguished from no-anchor.
        if (
            self.trust_state is TrustState.SIGNER_UNTRUSTED
            and self.supplied_fingerprint is not None
        ):
            return 4
        # No anchor supplied: untrusted-but-self-consistent.
        if self.trust_state is TrustState.SIGNER_UNTRUSTED:
            return 0 if self.allow_untrusted else 1
        # Trusted-verified path. A failed-run record that verifies cleanly
        # must not look identical to a successful run. Return 7 unless
        # explicitly downgraded.
        if self.failed_run:
            return 0 if self.allow_failed_run else 7
        return 0


def verify_manifest(
    manifest_path: Path,
    *,
    cwd: Path,
    expected_fingerprint: str | None = None,
    expected_pubkey_path: Path | None = None,
    strict_runtime: bool = False,
    allow_untrusted: bool = False,
    allow_failed_run: bool = False,
    check_untrusted_artifacts: bool = False,
) -> VerifyResult:
    """Run the full verification flow against a manifest on disk.

    Args:
        manifest_path: Path to the ``manifest.json`` to verify.
        cwd: Working directory for artifact-hash recomputation. Relative paths
            in the manifest are resolved against this directory.
        expected_fingerprint: Optional ``sha256:<64-hex>`` fingerprint
            supplied by the verifier via ``--fingerprint``. Compared against
            the fingerprint recomputed from the manifest's embedded pubkey.
        expected_pubkey_path: Optional path to a PEM-encoded pubkey file
            supplied via ``--pubkey``. Its fingerprint is computed and compared
            the same way.
        strict_runtime: If True, runtime-field drift contributes to exit code.
        allow_untrusted: If True, the no-anchor case downgrades to exit 0.
        check_untrusted_artifacts: If True, the verifier hashes declared
            artifacts even when the signer is untrusted. Default is False: an
            untrusted manifest must not be allowed to induce arbitrary local
            file reads (even within the workspace) without explicit
            acknowledgment. Trusted signers (matching ``--fingerprint`` or
            ``--pubkey``) ALWAYS get artifact checks regardless of this flag.

    Returns:
        A ``VerifyResult`` carrying the trust state, drifts, and derived exit
        code.
    """
    # 1. Load envelope.
    envelope = _load_envelope(manifest_path)

    # 2. Extract embedded pubkey + recompute its fingerprint BEFORE signature
    #    verification, so we can return AnchorMismatch even on signature
    #    failure (caller wants both pieces of information).
    statement = _decode_statement(envelope)
    _reject_foreign_predicate_type(statement)
    _validate_signrun_predicate_consistency(statement)
    embedded_pub = _extract_embedded_pubkey(statement)
    recomputed_fingerprint = compute_fingerprint(embedded_pub)

    # 3. Resolve the externally-supplied fingerprint (if any).
    supplied_fingerprint = _resolve_supplied_fingerprint(
        expected_fingerprint, expected_pubkey_path
    )

    # 4. Verify the DSSE signature using the embedded pubkey (NOT the
    #    envelope's keyid, which is unsigned and not part of the PAE).
    try:
        verify_envelope(envelope, embedded_pub)
    except SignatureInvalid:
        return VerifyResult(
            trust_state=TrustState.SIGNATURE_INVALID,
            recomputed_fingerprint=recomputed_fingerprint,
            supplied_fingerprint=supplied_fingerprint,
            strict_runtime=strict_runtime,
            allow_untrusted=allow_untrusted,
        )

    # 5. Determine trust state from anchor comparison.
    trust_state = _resolve_trust_state(recomputed_fingerprint, supplied_fingerprint)

    # 6. Check unstable_run + failed_run + synthetic-marker flags.
    #
    # "Execution failed" and "synthetic-marker subject" are distinct. A failed
    # run can still produce real outputs (partial output before a crash, or a
    # prior run's output the script didn't overwrite), so the manifest records
    # the failure AND real subject artifacts. Therefore:
    #   * Any predicate.exit_code != 0 is a failed-run record (drives exit 7
    #     unless --allow-failed-run).
    #   * Output-drift checks are skipped only when the subject IS the
    #     synthetic <execution_failed> marker (no real outputs to verify).
    predicate = statement.get("predicate", {})
    capture_coverage = predicate.get("capture_coverage", {})
    unstable_run = capture_coverage.get("input_stability") == "unstable_run"
    failed_run = _is_execution_failed(statement)
    synthetic_marker = _has_synthetic_no_output_marker(statement)

    # 7. Artifact drift checks.
    #
    # Untrusted-signer manifests can name attacker-selected local paths within
    # the workspace; skip artifact-hash recomputation unless the user opts in
    # via check_untrusted_artifacts. Trusted signers always get the full check.
    # Synthetic-marker subjects have no real outputs to check, but real outputs
    # in the subject of a failed run still must be verified.
    artifact_drifts: list[ArtifactDrift] = []
    artifact_checks_skipped = False
    if trust_state is TrustState.TRUSTED_VERIFIED or check_untrusted_artifacts:
        artifact_drifts = _detect_artifact_drift(
            statement, cwd, check_outputs=not synthetic_marker
        )
    else:
        artifact_checks_skipped = True

    # 8. Compare runtime fields to current environment.
    runtime_drifts = _detect_runtime_drift(statement, cwd)

    return VerifyResult(
        trust_state=trust_state,
        recomputed_fingerprint=recomputed_fingerprint,
        supplied_fingerprint=supplied_fingerprint,
        artifact_drifts=artifact_drifts,
        runtime_drifts=runtime_drifts,
        unstable_run=unstable_run,
        failed_run=failed_run,
        artifact_checks_skipped=artifact_checks_skipped,
        strict_runtime=strict_runtime,
        allow_untrusted=allow_untrusted,
        allow_failed_run=allow_failed_run,
    )


def _reject_foreign_predicate_type(statement: dict[str, Any]) -> None:
    """Reject manifests whose ``predicateType`` is not signrun's v0.1 URL.

    v0.1 verifiers explicitly reject unknown ``predicateType`` values rather
    than fall back to generic in-toto verification (see docs/schema.md).
    Generic-fallback semantics are deferred to a future version that needs
    cross-version interoperability; v0.1 keeps the contract narrow and matches
    what the verifier actually implements.
    """
    if not is_signrun_predicate(statement):
        actual = statement.get("predicateType", "<missing>")
        raise StatementSchemaError(
            f"Statement predicateType {actual!r} is not signrun's v0.1 URL "
            f"({SIGNRUN_PREDICATE_TYPE!r}). v0.1 verifiers reject manifests "
            f"for other predicate types; see docs/schema.md."
        )


def _validate_signrun_predicate_consistency(statement: dict[str, Any]) -> None:
    """Reject internally-inconsistent signrun statements.

    Defense-in-depth against malformed combinations that ``wrap`` would never
    emit but an attacker with a trusted key could construct. Reject:

    1. Synthetic ``<execution_failed>`` marker subject with
       ``predicate.exit_code == 0`` (impossible from a well-formed wrap;
       would suppress output checks on a record claiming success).
    2. Synthetic marker mixed with real subjects (only one or the other is
       legitimate).
    """
    subjects = statement.get("subject", [])
    if not subjects:
        return  # in-toto schema already requires non-empty subject elsewhere

    has_synthetic = any(s.get("name") == EXECUTION_FAILED_MARKER for s in subjects)
    has_real = any(s.get("name") != EXECUTION_FAILED_MARKER for s in subjects)

    if has_synthetic and has_real:
        raise StatementSchemaError(
            "Statement subject mixes the synthetic <execution_failed> marker "
            "with real subjects; signrun emits one or the other, never both."
        )

    exit_code = statement.get("predicate", {}).get("exit_code")
    if has_synthetic and exit_code == 0:
        raise StatementSchemaError(
            "Statement subject is the synthetic <execution_failed> marker but "
            "predicate.exit_code is 0; this combination cannot be produced by "
            "a well-formed signrun wrap and indicates manifest forgery."
        )


def _is_execution_failed(statement: dict[str, Any]) -> bool:
    """True iff the wrapped script exited with a non-zero status.

    Any non-zero ``predicate.exit_code`` is a failed-run record, regardless of
    whether real outputs are present in the subject. This is intentionally
    independent of the synthetic-marker check: a failed run with real outputs
    must not verify as a success.
    """
    return statement.get("predicate", {}).get("exit_code", 0) != 0


def _has_synthetic_no_output_marker(statement: dict[str, Any]) -> bool:
    """True iff the subject is exactly the synthetic ``<execution_failed>`` marker.

    Failed runs with real outputs do NOT have the marker and DO get their
    outputs verified. See ``signrun.wrap.EXECUTION_FAILED_MARKER``.
    """
    subjects = statement.get("subject", [])
    if len(subjects) != 1:
        return False
    return subjects[0].get("name") == EXECUTION_FAILED_MARKER


def raise_for_anchor_mismatch(result: VerifyResult) -> None:
    """Raise ``AnchorMismatch`` if the result indicates a mismatch.

    Callers that prefer exception-based control flow over inspecting
    ``result.exit_code == 4`` can use this helper.
    """
    if (
        result.trust_state is TrustState.SIGNER_UNTRUSTED
        and result.supplied_fingerprint is not None
        and result.supplied_fingerprint != result.recomputed_fingerprint
    ):
        raise AnchorMismatch(
            expected=result.supplied_fingerprint,
            recomputed=result.recomputed_fingerprint,
        )


def raise_for_untrusted(result: VerifyResult) -> None:
    """Raise ``UntrustedSigner`` if no anchor was supplied and not allowed."""
    if (
        result.trust_state is TrustState.SIGNER_UNTRUSTED
        and result.supplied_fingerprint is None
        and not result.allow_untrusted
    ):
        raise UntrustedSigner(
            "Envelope self-consistent but no trust anchor supplied. "
            "Pass --pubkey <path> or --fingerprint <sha256:hex> to verify "
            "against the signer's published key; or --allow-untrusted to "
            "accept self-consistency only."
        )


def raise_for_artifact_drift(result: VerifyResult) -> None:
    """Raise ``DriftDetected`` (first drift class encountered) on artifact drift."""
    if not result.artifact_drifts:
        return
    by_class: dict[str, list[str]] = {}
    for d in result.artifact_drifts:
        by_class.setdefault(d.drift_class, []).append(d.path)
    primary_class, primary_paths = next(iter(by_class.items()))
    raise DriftDetected(drift_class=primary_class, paths=primary_paths)


# ----- Internals -----


def _load_envelope(manifest_path: Path) -> dict[str, Any]:
    if not manifest_path.exists():
        raise EnvelopeSchemaError(f"Manifest not found at {manifest_path}")
    try:
        envelope = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as exc:
        raise EnvelopeSchemaError(f"Manifest at {manifest_path} is not valid JSON: {exc}") from exc
    validate_envelope_schema(envelope)
    return envelope


def _decode_statement(envelope: dict[str, Any]) -> dict[str, Any]:
    """Decode the envelope payload (via dsse.decode_payload) and parse the Statement."""
    return parse_statement(decode_payload(envelope))


def _extract_embedded_pubkey(statement: dict[str, Any]) -> Any:
    """Read ``predicate.verification_material.public_key.key_bytes_base64`` and decode it."""
    try:
        b64 = statement["predicate"]["verification_material"]["public_key"][
            "key_bytes_base64"
        ]
    except (KeyError, TypeError) as exc:
        raise StatementSchemaError(
            "Statement missing predicate.verification_material.public_key.key_bytes_base64"
        ) from exc
    if not isinstance(b64, str):
        raise StatementSchemaError(
            "predicate.verification_material.public_key.key_bytes_base64 must be a string"
        )
    return public_key_from_base64_raw(b64)


def _resolve_supplied_fingerprint(
    expected_fingerprint: str | None, expected_pubkey_path: Path | None
) -> str | None:
    """Reduce the (--fingerprint, --pubkey) flag pair to a single canonical fingerprint."""
    if expected_fingerprint and expected_pubkey_path:
        # Both supplied: they must agree, otherwise the user is giving
        # contradictory anchors. Reject upfront.
        pub = load_public_key(expected_pubkey_path)
        from_pubkey = compute_fingerprint(pub)
        if not compare_fingerprints(expected_fingerprint, from_pubkey):
            raise AnchorMismatch(
                expected=expected_fingerprint,
                recomputed=from_pubkey,
                message=(
                    f"--fingerprint {expected_fingerprint!r} and "
                    f"--pubkey {expected_pubkey_path} do not refer to the same key "
                    f"(pubkey fingerprint is {from_pubkey!r})"
                ),
            )
        return expected_fingerprint
    if expected_fingerprint:
        return expected_fingerprint
    if expected_pubkey_path:
        return compute_fingerprint(load_public_key(expected_pubkey_path))
    return None


def _resolve_trust_state(
    recomputed_fingerprint: str, supplied_fingerprint: str | None
) -> TrustState:
    if supplied_fingerprint is None:
        return TrustState.SIGNER_UNTRUSTED
    if compare_fingerprints(supplied_fingerprint, recomputed_fingerprint):
        return TrustState.TRUSTED_VERIFIED
    return TrustState.SIGNER_UNTRUSTED


def _detect_artifact_drift(
    statement: dict[str, Any], cwd: Path, *, check_outputs: bool = True
) -> list[ArtifactDrift]:
    """Walk declared inputs, outputs, code, and imported modules; report drifts.

    ``check_outputs=False`` skips declared_outputs + discovered_outputs, used
    for failed-run records where outputs are absent by design but inputs and
    code remain meaningful evidence.
    """
    drifts: list[ArtifactDrift] = []
    predicate = statement.get("predicate", {})

    # Declared inputs -- always checked.
    for entry in predicate.get("declared_inputs", []):
        drift = _check_entry(entry, cwd, "input")
        if drift is not None:
            drifts.append(drift)

    # Declared outputs + discovered outputs -- only when outputs are expected.
    if check_outputs:
        for entry in predicate.get("declared_outputs", []):
            drift = _check_entry(entry, cwd, "output")
            if drift is not None:
                drifts.append(drift)

        for entry in predicate.get("discovered_outputs", []):
            drift = _check_entry(entry, cwd, "output")
            if drift is not None:
                drifts.append(drift)

    # Entrypoint -- always checked (code evidence is meaningful on success AND failure).
    entrypoint = predicate.get("code", {}).get("entrypoint")
    if entrypoint:
        drift = _check_entry(
            {"path": entrypoint["path"], "sha256": entrypoint["sha256"], "size": None},
            cwd,
            "code",
        )
        if drift is not None:
            drifts.append(drift)

    # Imported modules (project-local, relative paths under cwd).
    for entry in predicate.get("code", {}).get("imported_modules", []):
        drift = _check_module_entry(entry, cwd)
        if drift is not None:
            drifts.append(drift)

    return drifts


def _check_artifact(
    *, path_str: str, expected: str, label: str, cwd: Path, drift_class: str
) -> ArtifactDrift | None:
    """Resolve ``path_str`` under ``cwd`` and compare its hash to ``expected``.

    Returns an ``ArtifactDrift`` (labeled ``label``) when the path is unsafe,
    missing, or modified; None when it matches. Unsafe paths become drift rather
    than hard errors so the user sees the issue and can judge the manifest's
    origin.
    """
    resolved, error = resolve_under_workspace(path_str, cwd)
    if error is not None:
        return ArtifactDrift(
            drift_class=drift_class,
            path=label,
            expected_sha256=expected,
            actual_sha256=None,
            reason=f"refused: {error}",
        )
    assert resolved is not None  # for the type checker

    if not resolved.exists():
        return ArtifactDrift(
            drift_class=drift_class,
            path=label,
            expected_sha256=expected,
            actual_sha256=None,
            reason="missing",
        )
    actual = sha256_file(resolved)
    if actual != expected:
        return ArtifactDrift(
            drift_class=drift_class,
            path=label,
            expected_sha256=expected,
            actual_sha256=actual,
            reason="modified",
        )
    return None


def _check_entry(
    entry: dict[str, Any], cwd: Path, drift_class: str
) -> ArtifactDrift | None:
    path_str = entry.get("path")
    expected = entry.get("sha256")
    if not isinstance(path_str, str) or not isinstance(expected, str):
        return None
    return _check_artifact(
        path_str=path_str, expected=expected, label=path_str, cwd=cwd, drift_class=drift_class
    )


def _check_module_entry(entry: dict[str, Any], cwd: Path) -> ArtifactDrift | None:
    """imported_modules are project-local with relative paths under cwd; apply
    the same workspace-safety constraints as other artifacts. Drift is labeled
    with the module ``name`` rather than its path."""
    path_str = entry.get("path")
    expected = entry.get("sha256")
    name = entry.get("name", path_str)
    if not isinstance(path_str, str) or not isinstance(expected, str):
        return None
    return _check_artifact(
        path_str=path_str, expected=expected, label=str(name), cwd=cwd, drift_class="imported_module"
    )


def _detect_runtime_drift(
    statement: dict[str, Any], cwd: Path
) -> list[RuntimeDriftEntry]:
    """Compare manifest runtime fields to the current environment.

    Always informational unless ``--strict-runtime`` is passed.
    """
    drifts: list[RuntimeDriftEntry] = []
    manifest_runtime = statement.get("predicate", {}).get("runtime", {})

    # installed_packages_sha256: re-run pip freeze and compare.
    expected_pip = manifest_runtime.get("installed_packages_sha256")
    if isinstance(expected_pip, str):
        try:
            actual_pip = compute_installed_packages_sha256()
        except Exception:  # noqa: BLE001 -- best-effort runtime probe
            actual_pip = None
        if actual_pip != expected_pip:
            drifts.append(
                RuntimeDriftEntry(
                    field="installed_packages_sha256",
                    expected=expected_pip,
                    actual=actual_pip,
                )
            )

    # dependency_spec_sha256: re-detect and re-hash.
    manifest_spec = manifest_runtime.get("dependency_spec_sha256")
    actual_spec_pair = compute_dependency_spec_sha256(cwd)
    if isinstance(manifest_spec, dict) and actual_spec_pair is not None:
        actual_spec = {"name": actual_spec_pair[0], "sha256": actual_spec_pair[1]}
        if actual_spec != manifest_spec:
            drifts.append(
                RuntimeDriftEntry(
                    field="dependency_spec_sha256",
                    expected=json.dumps(manifest_spec, sort_keys=True),
                    actual=json.dumps(actual_spec, sort_keys=True),
                )
            )

    # lockfile.
    manifest_lock = manifest_runtime.get("lockfile")
    actual_lock = compute_lockfile_info(cwd)
    if manifest_lock != actual_lock:
        drifts.append(
            RuntimeDriftEntry(
                field="lockfile",
                expected=json.dumps(manifest_lock, sort_keys=True) if manifest_lock else None,
                actual=json.dumps(actual_lock, sort_keys=True) if actual_lock else None,
            )
        )

    # platform.
    expected_platform = manifest_runtime.get("platform")
    if isinstance(expected_platform, str) and expected_platform != sys.platform:
        drifts.append(
            RuntimeDriftEntry(
                field="platform",
                expected=expected_platform,
                actual=sys.platform,
            )
        )

    return drifts
